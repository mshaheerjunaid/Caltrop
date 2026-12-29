//! Who ran a measurement and on which computer.
//!
//! Every tool that seals a ledger puts this in the ledger's second entry and
//! prints it at the top of its report, so a number in the paper can be traced
//! to the person and the machine behind it as well as to the run. The person
//! comes from the `CALTROP_OPERATOR` environment variable, falling back to the
//! account name, and the machine from `CALTROP_MACHINE`, falling back to the
//! computer's network name, which the ledger keeps either way. The processor
//! is read from the CPU itself where it can be, since Windows only offers a
//! family and model number otherwise, and is written without trademark marks.

/// The computer and the person behind one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// The computer's network name.
    pub host: String,
    /// The machine as it should be named in a report, such as its model.
    pub machine: String,
    /// The person running the measurement.
    pub operator: String,
    /// The processor's marketing name.
    pub cpu: String,
}

fn first_set(names: &[&str]) -> Option<String> {
    names
        .iter()
        .filter_map(|n| std::env::var(n).ok())
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
}

/// The processor's brand string, from CPUID leaves 0x80000002 to 0x80000004.
#[cfg(target_arch = "x86_64")]
fn cpu_from_cpuid() -> Option<String> {
    use std::arch::x86_64::__cpuid;
    if __cpuid(0x8000_0000).eax < 0x8000_0004 {
        return None;
    }
    let mut bytes = Vec::with_capacity(48);
    for leaf in 0x8000_0002u32..=0x8000_0004 {
        let r = __cpuid(leaf);
        for word in [r.eax, r.ebx, r.ecx, r.edx] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    let name = text.trim_matches(char::from(0)).trim();
    (!name.is_empty()).then(|| name.split_whitespace().collect::<Vec<_>>().join(" "))
}

#[cfg(not(target_arch = "x86_64"))]
fn cpu_from_cpuid() -> Option<String> {
    None
}

/// A processor name as people write it: no (R), (TM) or stray "CPU" word.
pub fn tidy_cpu(name: &str) -> String {
    let mut s = name.to_string();
    for mark in ["(R)", "(r)", "(TM)", "(tm)", "\u{ae}", "\u{2122}"] {
        s = s.replace(mark, "");
    }
    s.split_whitespace()
        .filter(|w| *w != "CPU")
        .collect::<Vec<_>>()
        .join(" ")
}

/// The processor's name: CPUID, then /proc/cpuinfo, then what Windows puts
/// in `PROCESSOR_IDENTIFIER`.
pub fn cpu_model() -> String {
    if let Some(name) = cpu_from_cpuid() {
        return tidy_cpu(&name);
    }
    if let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") {
        if let Some(line) = text.lines().find(|l| l.starts_with("model name")) {
            if let Some((_, v)) = line.split_once(':') {
                return tidy_cpu(v.trim());
            }
        }
    }
    first_set(&["PROCESSOR_IDENTIFIER"]).unwrap_or_else(|| "unknown".into())
}

/// A line of text with its first letter in capitals, as every line Caltrop
/// prints begins.
pub fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) if c.is_lowercase() => c.to_uppercase().chain(chars).collect(),
        _ => text.to_string(),
    }
}

impl Provenance {
    /// This computer and the person running this process.
    pub fn here() -> Provenance {
        let host = first_set(&["COMPUTERNAME", "HOSTNAME"])
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "unknown".into());
        let operator = first_set(&["CALTROP_OPERATOR", "USERNAME", "USER"])
            .unwrap_or_else(|| "unknown".into());
        let machine = first_set(&["CALTROP_MACHINE"]).unwrap_or_else(|| host.clone());
        Provenance {
            host,
            machine,
            operator,
            cpu: cpu_model(),
        }
    }

    /// The ledger form, `host=...; machine=...; operator=...; cpu=...`.
    /// Values may hold spaces, so fields are separated by a semicolon and a
    /// space, and a semicolon inside a value becomes a comma.
    pub fn entry(&self) -> String {
        let clean = |v: &str| v.replace(';', ",");
        format!(
            "host={}; machine={}; operator={}; cpu={}",
            clean(&self.host),
            clean(&self.machine),
            clean(&self.operator),
            clean(&self.cpu)
        )
    }

    /// One line for the head of a report.
    pub fn line(&self) -> String {
        format!("Run by {} on {}, {}", self.operator, self.machine, self.cpu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_keeps_every_field_and_no_stray_separator() {
        let p = Provenance {
            host: "LAB-1".into(),
            machine: "Lab desktop".into(),
            operator: "A; B".into(),
            cpu: "Some Chip".into(),
        };
        assert_eq!(
            p.entry(),
            "host=LAB-1; machine=Lab desktop; operator=A, B; cpu=Some Chip"
        );
        assert_eq!(p.line(), "Run by A; B on Lab desktop, Some Chip");
        let mut l = crate::ledger::Ledger::new();
        l.append(1, "run.provenance", &p.entry()).unwrap();
    }

    #[test]
    fn a_sentence_starts_with_a_capital() {
        assert_eq!(sentence("could not write x"), "Could not write x");
        assert_eq!(sentence("Already"), "Already");
        assert_eq!(sentence(""), "");
        assert_eq!(sentence("--key"), "--key");
    }

    #[test]
    fn processor_names_lose_their_trademark_marks() {
        assert_eq!(
            tidy_cpu("Intel(R) Core(TM) i9-14900HX"),
            "Intel Core i9-14900HX"
        );
        assert_eq!(
            tidy_cpu("Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz"),
            "Intel Core i7-8700 @ 3.20GHz"
        );
        assert_eq!(
            tidy_cpu("AMD Ryzen 9 7950X 16-Core Processor"),
            "AMD Ryzen 9 7950X 16-Core Processor"
        );
    }

    #[test]
    fn this_machine_has_a_host_an_operator_and_a_processor() {
        let p = Provenance::here();
        assert!(!p.host.is_empty() && !p.operator.is_empty() && !p.cpu.is_empty());
        assert!(!p.cpu.contains('\0'));
    }
}
