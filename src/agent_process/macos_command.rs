//! Fixed value-free QEMU/Seatbelt configuration. No spawn or permission API.
use super::macos_model::{Directory, Network, ProfileCore, valid_digest};
use crate::{Error, Result};

pub struct CommandPlan {
    pub executable: String,
    pub arguments: Vec<String>,
    pub policy: String,
}

fn quoted(path: &str) -> Result<String> {
    serde_json::to_string(path).map_err(|_| Error::Configuration)
}
fn literal(path: &str) -> Result<String> {
    Ok(format!("(literal {})", quoted(path)?))
}

/// FDs must be the distinct inherited, connected control/ACP streams, verified
/// by the trusted launcher. This public plan cannot establish that native fact.
pub fn build(
    core: &ProfileCore,
    scratch: &Directory,
    nonce: &str,
    profile_sha256: &str,
    control_fd: i32,
    acp_fd: i32,
) -> Result<CommandPlan> {
    core.validate()?;
    scratch.validate()?;
    if !super::valid_nonce(nonce)
        || !valid_digest(profile_sha256)
        || control_fd < 3
        || acp_fd < 3
        || control_fd == acp_fd
    {
        return Err(Error::Configuration);
    }
    let code = core
        .code
        .iter()
        .map(|a| literal(&a.path))
        .collect::<Result<Vec<_>>>()?
        .join(" ");
    let images = [literal(&core.kernel.path)?, literal(&core.initramfs.path)?].join(" ");
    let system = "(subpath \"/usr/lib\") (subpath \"/System/Library\") (subpath \"/System/Volumes/Preboot/Cryptexes/OS\")";
    // The admitted native policy: one same-birth exec to this exact VMM, no
    // process fork, no writable shared home or host filesystem device.
    let policy = format!(
        "(version 1)\n(allow default)\n(deny process-fork)\n\
         (deny process-exec (require-not {}))\n\
         (deny file-write* (require-not (subpath {})))\n\
         (deny file-read-data (require-not (require-any (vnode-type DIRECTORY) {code} {images} {system} (subpath \"/usr/share\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\"))))\n\
         (deny file-map-executable (require-not (require-any {code} {system})))\n",
        literal(&core.vmm.path)?,
        quoted(&scratch.path)?
    );
    let mut args = [
        "-no-user-config",
        "-nodefaults",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "null",
        "-no-reboot",
        "-accel",
        "hvf",
        "-machine",
        "virt,gic-version=3,highmem=off",
        "-cpu",
        "host",
        "-smp",
        "1",
        "-m",
    ]
    .map(str::to_owned)
    .to_vec();
    args.extend([core.memory_mib.to_string(), "-kernel".into(), core.kernel.path.clone(), "-initrd".into(), core.initramfs.path.clone(), "-append".into(),
        format!("console=ttyAMA0 rdinit=/init panic=0 acpflow_nonce={nonce} acpflow_profile={profile_sha256}")]);
    match core.network {
        Network::None => args.extend(["-nic".into(), "none".into()]),
        Network::User => args.extend([
            "-netdev".into(),
            "user,id=network".into(),
            "-device".into(),
            "virtio-net-pci,netdev=network,romfile=".into(),
        ]),
    }
    args.extend([
        "-device".into(),
        "virtio-serial-pci,id=ports".into(),
        "-chardev".into(),
        format!("socket,id=control,fd={control_fd}"),
        "-device".into(),
        "virtserialport,bus=ports.0,chardev=control,name=org.acpflow.agent.control".into(),
        "-chardev".into(),
        format!("socket,id=acp,fd={acp_fd}"),
        "-device".into(),
        "virtserialport,bus=ports.0,chardev=acp,name=org.acpflow.agent.acp".into(),
    ]);
    Ok(CommandPlan {
        executable: core.vmm.path.clone(),
        arguments: args,
        policy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan(network: Network) -> CommandPlan {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/support/fixtures/macos_profile_v1.json"
        ))
        .unwrap();
        let mut core: ProfileCore =
            serde_json::from_value(fixture["profile_core"].clone()).unwrap();
        core.network = network;
        build(
            &core,
            &Directory {
                path: "/SYNTHETIC/scratch".into(),
                device: 1,
                inode: 2,
            },
            "11111111-1111-4111-8111-111111111111",
            &"a".repeat(64),
            6,
            7,
        )
        .unwrap()
    }
    #[test]
    fn user_nic_has_an_explicit_empty_option_rom() {
        let plan = plan(Network::User);
        let nics: Vec<_> = plan
            .arguments
            .iter()
            .filter(|a| a.starts_with("virtio-net-pci,"))
            .collect();
        assert_eq!(nics.len(), 1);
        let properties: Vec<_> = nics[0].split(',').collect();
        assert!(properties.contains(&"netdev=network"));
        assert_eq!(
            properties
                .iter()
                .filter(|p| p.starts_with("romfile="))
                .copied()
                .collect::<Vec<_>>(),
            ["romfile="]
        );
        assert!(
            !plan
                .arguments
                .iter()
                .any(|a| ["-L", "-bios", "-pflash"].contains(&a.as_str()))
        );
    }
    #[test]
    fn no_network_plan_does_not_add_a_rom_or_nic() {
        let plan = plan(Network::None);
        assert!(plan.arguments.windows(2).any(|p| p == ["-nic", "none"]));
        assert!(
            !plan
                .arguments
                .iter()
                .any(|a| a.contains("virtio-net") || a.contains("romfile") || a.contains("rombar"))
        );
    }
}
