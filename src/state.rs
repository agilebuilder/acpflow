use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowStatus {
    Pending,
    Running,
    WaitingHuman,
    WaitingSignal,
    Succeeded,
    Failed,
    Cancelled,
}
impl FlowStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::WaitingHuman => "waiting_human",
            Self::WaitingSignal => "waiting_signal",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
    pub fn terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
    pub fn allows(self, next: Self) -> bool {
        !self.terminal()
            && match self {
                Self::Pending => matches!(next, Self::Running | Self::Cancelled | Self::Failed),
                Self::Running => matches!(
                    next,
                    Self::WaitingHuman
                        | Self::WaitingSignal
                        | Self::Succeeded
                        | Self::Failed
                        | Self::Cancelled
                ),
                Self::WaitingHuman | Self::WaitingSignal => {
                    matches!(next, Self::Running | Self::Cancelled | Self::Failed)
                }
                _ => false,
            }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Pending,
    Running,
    AwaitingHuman,
    Succeeded,
    Failed,
    Cancelled,
    Skipped,
}
impl NodeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::AwaitingHuman => "awaiting_human",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Skipped => "skipped",
        }
    }
    pub fn allows(self, next: Self, transient: bool) -> bool {
        match self {
            Self::Pending => matches!(next, Self::Running | Self::Cancelled | Self::Skipped),
            Self::Running => matches!(
                next,
                Self::Succeeded | Self::Failed | Self::Cancelled | Self::AwaitingHuman
            ),
            Self::AwaitingHuman => matches!(next, Self::Running | Self::Failed | Self::Cancelled),
            Self::Failed => transient && next == Self::Pending,
            _ => false,
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Transient,
    Permanent,
}
impl ErrorClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Transient => "transient",
            Self::Permanent => "permanent",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_flows_and_successful_nodes_do_not_reopen() {
        for terminal in [
            FlowStatus::Succeeded,
            FlowStatus::Failed,
            FlowStatus::Cancelled,
        ] {
            for next in [
                FlowStatus::Pending,
                FlowStatus::Running,
                FlowStatus::Succeeded,
                FlowStatus::Failed,
                FlowStatus::Cancelled,
            ] {
                assert!(!terminal.allows(next));
            }
        }
        assert!(!NodeStatus::Succeeded.allows(NodeStatus::Running, true));
        assert!(!NodeStatus::Failed.allows(NodeStatus::Pending, false));
        assert!(NodeStatus::Failed.allows(NodeStatus::Pending, true));
    }
}
