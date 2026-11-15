//! Delivery metadata over the single append-only event log. No raw state payloads.
use crate::{
    Error, Result,
    event::{self, Event},
    store::{Store, find_event, sql},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

const MANAGEMENT: &str = "'OutboxDeadLettered','OutboxRetried'";

pub(crate) fn enqueue(tx: &Transaction<'_>, event: &Event) -> Result<()> {
    if !matches!(event.kind.as_str(), "OutboxDeadLettered" | "OutboxRetried") {
        sql(tx.execute(
            "INSERT INTO outbox(consumer_id,event_id,seq) SELECT consumer_id,?1,?2 FROM outbox_consumers WHERE start_seq<=?2",
            params![event.event_id, event.seq],
        ))?;
    }
    Ok(())
}

pub(crate) fn verify(db: &Connection) -> Result<()> {
    let invalid: bool = sql(db.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM outbox o LEFT JOIN event_log e ON o.seq=e.seq LEFT JOIN outbox_consumers c ON o.consumer_id=c.consumer_id WHERE e.event_id IS NULL OR e.event_id!=o.event_id OR c.consumer_id IS NULL OR o.seq<c.start_seq OR e.kind IN ({MANAGEMENT}) OR o.cycle<1 OR o.retries<0 OR o.retries>8 OR o.attempts_total<o.retries OR o.status NOT IN ('pending','inflight','delivered','dead') OR (o.status='inflight')!=(o.lease_until IS NOT NULL) OR (o.status IN ('inflight','delivered'))!=(o.lease_token IS NOT NULL) OR (o.status='delivered')!=(o.delivered_at IS NOT NULL) OR (o.status='dead')!=(o.dead_lettered_at IS NOT NULL) OR (o.status='dead' AND o.retries!=8) OR (o.status='pending' AND o.retries>=8))"),
        [], |r| r.get(0),
    ))?;
    let missing: bool = sql(db.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM outbox_consumers c JOIN event_log e ON e.seq>=c.start_seq LEFT JOIN outbox o ON o.consumer_id=c.consumer_id AND o.seq=e.seq WHERE e.kind NOT IN ({MANAGEMENT}) AND o.event_id IS NULL)"),
        [], |r| r.get(0),
    ))?;
    if invalid || missing {
        return Err(Error::Corrupt);
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct Delivery {
    pub consumer_id: String,
    pub event: Event,
    pub receipt: String,
    pub lease_until: i64,
}

#[derive(Debug, Serialize)]
pub struct DeadLetter {
    pub event_id: String,
    pub seq: i64,
    pub cycle: i64,
    pub attempts_total: i64,
    pub dead_lettered_at: i64,
}

fn now() -> Result<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Storage)?
            .as_millis(),
    )
    .map_err(|_| Error::Storage)
}

fn consumer(db: &Connection, id: &str) -> Result<bool> {
    sql(db
        .query_row(
            "SELECT enabled FROM outbox_consumers WHERE consumer_id=?1",
            [id],
            |r| r.get(0),
        )
        .optional())?
    .ok_or(Error::Configuration)
}

// Only fixed metadata enters these audit events; receipts and transport text never do.
fn audit(tx: &Transaction<'_>, id: &str, consumer: &str, cycle: i64, kind: &str) -> Result<()> {
    let source = find_event(tx, id)?.ok_or(Error::Corrupt)?;
    let key = event::digest(event::canonical_encode(&(consumer, id, cycle, kind))?.as_bytes());
    let event_id = format!("outbox:{key}");
    if find_event(tx, &event_id)?.is_some() {
        return Ok(());
    }
    let (seq, prev_hash): (i64, String) = sql(tx.query_row(
        "SELECT seq+1,hash FROM event_log ORDER BY seq DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    let payload = json!({"consumer_id":consumer,"source_event_id":id,"cycle":cycle,"_engine_audit_only":true});
    let original = event::NewEvent {
        event_id: event_id.clone(),
        flow_instance_id: source.flow_instance_id.clone(),
        node_instance_id: None,
        kind: kind.into(),
        payload: payload.clone(),
    };
    let mut entry = Event {
        seq,
        event_id,
        prev_hash,
        hash: String::new(),
        content_hash: original.content_hash()?,
        ts: event::timestamp(),
        flow_instance_id: source.flow_instance_id,
        node_instance_id: None,
        kind: kind.into(),
        payload,
    };
    entry.hash = entry.calculate_hash()?;
    sql(tx.execute("INSERT INTO event_log(seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload) VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,?8,?9)", params![entry.seq,entry.event_id,entry.prev_hash,entry.hash,entry.content_hash,entry.ts,entry.flow_instance_id,entry.kind,event::encode(&entry.payload)?]))?;
    sql(tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![entry.flow_instance_id, entry.seq, entry.hash, entry.ts],
    ))?;
    Ok(())
}

fn release(tx: &Transaction<'_>, consumer: &str, id: &str, time: i64) -> Result<()> {
    let (retries, cycle): (i64, i64) = sql(tx.query_row(
        "SELECT retries,cycle FROM outbox WHERE consumer_id=?1 AND event_id=?2",
        params![consumer, id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    if retries >= 8 {
        sql(tx.execute("UPDATE outbox SET status='dead',lease_token=NULL,lease_until=NULL,dead_lettered_at=?3 WHERE consumer_id=?1 AND event_id=?2",params![consumer,id,time]))?;
        audit(tx, id, consumer, cycle, "OutboxDeadLettered")?;
    } else {
        let delay = (1i64 << (retries.saturating_sub(1) as u32)).min(60) * 1000;
        sql(tx.execute("UPDATE outbox SET status='pending',lease_token=NULL,lease_until=NULL,next_attempt_at=?3 WHERE consumer_id=?1 AND event_id=?2",params![consumer,id,time+delay]))?;
    }
    Ok(())
}

fn expire(tx: &Transaction<'_>, time: i64) -> Result<()> {
    let entries: Vec<(String, String)> = {
        let mut stmt = sql(tx.prepare("SELECT consumer_id,event_id FROM outbox WHERE status='inflight' AND lease_until<=?1 ORDER BY seq LIMIT 128"))?;
        sql(sql(stmt.query_map([time], |r| Ok((r.get(0)?, r.get(1)?))))?.collect())?
    };
    for (consumer, id) in entries {
        release(tx, &consumer, &id, time)?;
    }
    Ok(())
}

impl Store {
    /// Registration and backfill share the writer transaction with concurrent appends.
    pub fn register_consumer(&mut self, id: &str, start_seq: i64) -> Result<()> {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || start_seq < 1
        {
            return Err(Error::Configuration);
        }
        let tx = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let existing: Option<i64> = sql(tx
            .query_row(
                "SELECT start_seq FROM outbox_consumers WHERE consumer_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional())?;
        if let Some(old) = existing {
            return if old == start_seq {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        sql(tx.execute(
            "INSERT INTO outbox_consumers(consumer_id,start_seq) VALUES(?1,?2)",
            params![id, start_seq],
        ))?;
        sql(tx.execute(&format!("INSERT INTO outbox(consumer_id,event_id,seq) SELECT ?1,event_id,seq FROM event_log WHERE seq>=?2 AND kind NOT IN ({MANAGEMENT})"),params![id,start_seq]))?;
        sql(tx.commit())
    }

    pub fn set_consumer_enabled(&mut self, id: &str, enabled: bool) -> Result<()> {
        consumer(&self.connection, id)?;
        sql(self.connection.execute(
            "UPDATE outbox_consumers SET enabled=?2 WHERE consumer_id=?1",
            params![id, enabled],
        ))?;
        Ok(())
    }

    /// Maintenance is bounded; callers may tick again if more than 128 leases expired.
    pub fn outbox_tick(&mut self) -> Result<()> {
        self.verify_chain()?;
        let tx = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        expire(&tx, now()?)?;
        sql(tx.commit())
    }

    pub fn outbox_claim(&mut self, id: &str, limit: usize) -> Result<Vec<Delivery>> {
        if !(1..=128).contains(&limit) {
            return Err(Error::Configuration);
        }
        self.verify_chain()?;
        let tx = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let time = now()?;
        expire(&tx, time)?;
        let mut deliveries = Vec::new();
        if consumer(&tx, id)? {
            let candidates: Vec<(String, String, i64)> = {
                let mut stmt=sql(tx.prepare("SELECT event_id,status,next_attempt_at FROM outbox WHERE consumer_id=?1 AND status IN ('pending','inflight') ORDER BY seq LIMIT ?2"))?;
                sql(sql(stmt.query_map(params![id, limit as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                }))?
                .collect())?
            };
            for (event_id, status, next) in candidates {
                if status != "pending" || next > time {
                    break;
                }
                let receipt = uuid::Uuid::new_v4().to_string();
                let lease_until = time + 30_000;
                sql(tx.execute("UPDATE outbox SET status='inflight',lease_token=?3,lease_until=?4,retries=retries+1,attempts_total=attempts_total+1 WHERE consumer_id=?1 AND event_id=?2",params![id,event_id,receipt,lease_until]))?;
                deliveries.push(Delivery {
                    consumer_id: id.into(),
                    event: find_event(&tx, &event_id)?.ok_or(Error::Corrupt)?,
                    receipt,
                    lease_until,
                });
            }
        }
        sql(tx.commit())?;
        Ok(deliveries)
    }

    pub fn outbox_ack(&mut self, consumer_id: &str, id: &str, receipt: &str) -> Result<()> {
        self.outbox_receipt(consumer_id, id, receipt, true)
    }
    pub fn outbox_nack(&mut self, consumer_id: &str, id: &str, receipt: &str) -> Result<()> {
        self.outbox_receipt(consumer_id, id, receipt, false)
    }
    fn outbox_receipt(
        &mut self,
        consumer_id: &str,
        id: &str,
        receipt: &str,
        ack: bool,
    ) -> Result<()> {
        self.verify_chain()?;
        let tx = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let row: Option<(String,Option<String>,Option<i64>,i64)> = sql(tx.query_row("SELECT status,lease_token,lease_until,seq FROM outbox WHERE consumer_id=?1 AND event_id=?2",params![consumer_id,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional())?;
        let (status, token, until, seq) = row.ok_or(Error::Conflict)?;
        if token.as_deref() != Some(receipt) {
            return Err(Error::Conflict);
        }
        if status == "delivered" && ack {
            return Ok(());
        }
        let time = now()?;
        if status != "inflight" || until.is_none_or(|until| until <= time) {
            return Err(Error::Conflict);
        }
        if ack {
            let earlier: bool=sql(tx.query_row("SELECT EXISTS(SELECT 1 FROM outbox WHERE consumer_id=?1 AND seq<?2 AND status IN ('pending','inflight'))",params![consumer_id,seq],|r|r.get(0)))?;
            if earlier {
                return Err(Error::Conflict);
            }
            sql(tx.execute("UPDATE outbox SET status='delivered',lease_until=NULL,delivered_at=?3 WHERE consumer_id=?1 AND event_id=?2",params![consumer_id,id,time]))?;
        } else {
            release(&tx, consumer_id, id, time)?;
        }
        sql(tx.commit())
    }

    pub fn outbox_dead(&mut self, consumer_id: &str) -> Result<Vec<DeadLetter>> {
        self.outbox_tick()?;
        consumer(&self.connection, consumer_id)?;
        let mut stmt=sql(self.connection.prepare("SELECT event_id,seq,cycle,attempts_total,dead_lettered_at FROM outbox WHERE consumer_id=?1 AND status='dead' ORDER BY seq"))?;
        sql(sql(stmt.query_map([consumer_id], |r| {
            Ok(DeadLetter {
                event_id: r.get(0)?,
                seq: r.get(1)?,
                cycle: r.get(2)?,
                attempts_total: r.get(3)?,
                dead_lettered_at: r.get(4)?,
            })
        }))?
        .collect())
    }

    pub fn outbox_retry(&mut self, consumer_id: &str, id: &str, cycle: i64) -> Result<()> {
        self.verify_chain()?;
        if cycle < 1 {
            return Err(Error::Configuration);
        }
        let tx = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let key = event::digest(
            event::canonical_encode(&(consumer_id, id, cycle, "OutboxRetried"))?.as_bytes(),
        );
        if find_event(&tx, &format!("outbox:{key}"))?.is_some() {
            return Ok(());
        }
        let updated=sql(tx.execute("UPDATE outbox SET status='pending',cycle=cycle+1,retries=0,lease_token=NULL,lease_until=NULL,next_attempt_at=0,dead_lettered_at=NULL WHERE consumer_id=?1 AND event_id=?2 AND status='dead' AND cycle=?3",params![consumer_id,id,cycle]))?;
        if updated != 1 {
            return Err(Error::Conflict);
        }
        audit(&tx, id, consumer_id, cycle, "OutboxRetried")?;
        sql(tx.commit())
    }
}
