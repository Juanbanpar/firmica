use crate::{WorkerError, MAX_ADDRESS_SPACE_BYTES, MAX_CPU_SECONDS};
use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};

pub(crate) fn install_controls() -> Result<(), WorkerError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| WorkerError::Unavailable)?;
    for (resource, value) in [
        (Resource::Core, 0),
        (Resource::As, MAX_ADDRESS_SPACE_BYTES),
        (Resource::Cpu, MAX_CPU_SECONDS),
    ] {
        setrlimit(
            resource,
            Rlimit {
                current: Some(value),
                maximum: Some(value),
            },
        )
        .map_err(|_| WorkerError::Unavailable)?;
    }
    Ok(())
}
