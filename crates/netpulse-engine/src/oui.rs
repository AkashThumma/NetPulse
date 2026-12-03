use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Lookup MAC OUI vendors and detect IEEE 802 locally administered (randomized) MAC addresses.
#[derive(Debug, Clone)]
pub struct MacVendorDb {
    prefixes: HashMap<[u8; 3], String>,
}

impl Default for MacVendorDb {
    fn default() -> Self {
        Self::with_builtin()
    }
}

impl MacVendorDb {
    pub fn with_builtin() -> Self {
        let mut prefixes = HashMap::new();
        let builtin: &[([u8; 3], &str)] = &[
            ([0x30, 0x15, 0x77], "Zyxel Communications"),
            ([0x00, 0x19, 0xcb], "Zyxel Communications"),
            ([0x5c, 0xf4, 0xab], "Zyxel Communications"),
            ([0x98, 0xbd, 0x80], "Intel Corporate"),
            ([0x00, 0x1b, 0x21], "Intel Corporate"),
            ([0x3c, 0x97, 0x0e], "Intel Corporate"),
            ([0x74, 0xd8, 0x3e], "Intel Corporate"),
            ([0xa4, 0xcf, 0x99], "Intel Corporate"),
            ([0x24, 0x6a, 0x0e], "Realtek Semiconductor"),
            ([0x00, 0xe0, 0x4c], "Realtek Semiconductor"),
            ([0x52, 0x54, 0x00], "QEMU/KVM Virtual NIC"),
            ([0x08, 0x00, 0x27], "Oracle VirtualBox"),
            ([0x0a, 0x00, 0x27], "Oracle VirtualBox (Host-Only)"),
            ([0x00, 0x0c, 0x29], "VMware"),
            ([0x00, 0x50, 0x56], "VMware"),
            ([0x00, 0x15, 0x5d], "Microsoft Hyper-V"),
            ([0x00, 0x50, 0xf2], "Microsoft Corporation"),
            ([0xdc, 0xa6, 0x32], "Raspberry Pi Trading"),
            ([0xb8, 0x27, 0xeb], "Raspberry Pi Foundation"),
            ([0xe4, 0x5f, 0x01], "Raspberry Pi Trading"),
            ([0x28, 0xcd, 0xc1], "Raspberry Pi Trading"),
            ([0xf0, 0x18, 0x98], "Apple, Inc."),
            ([0x3c, 0x06, 0x30], "Apple, Inc."),
            ([0xa4, 0x83, 0xe7], "Apple, Inc."),
            ([0x00, 0x1c, 0xb3], "Apple, Inc."),
            ([0xac, 0xde, 0x48], "Private / Apple"),
            ([0x24, 0xda, 0x33], "Samsung Electronics"),
            ([0x50, 0x01, 0xbb], "Samsung Electronics"),
            ([0x8c, 0x79, 0xf5], "Samsung Electronics"),
            ([0xf4, 0x42, 0x8f], "Samsung Electronics"),
            ([0x3c, 0x5a, 0xb4], "Google, Inc."),
            ([0x54, 0x60, 0x09], "Google, Inc."),
            ([0xf4, 0xf5, 0xd8], "Google, Inc."),
            ([0x64, 0xbc, 0x0c], "LG Electronics"),
            ([0xc4, 0x9d, 0xed], "Microsoft Corporation"),
            ([0x28, 0x6c, 0x07], "Xiaomi Communications"),
            ([0x64, 0x09, 0x80], "Xiaomi Communications"),
            ([0x7c, 0x49, 0xeb], "Xiaomi Communications"),
            ([0x98, 0xfa, 0x9b], "LCFC / Lenovo"),
            ([0x50, 0xeb, 0xf6], "ASUSTek Computer"),
            ([0x04, 0xd4, 0xc4], "ASUSTek Computer"),
            ([0x50, 0xc7, 0xbf], "TP-Link Systems"),
            ([0xb0, 0xbe, 0x76], "TP-Link Systems"),
            ([0x98, 0xda, 0xc4], "TP-Link Systems"),
            ([0xc0, 0x56, 0x27], "Belkin International"),
            ([0x24, 0x0a, 0xc4], "Espressif (IoT)"),
            ([0x30, 0xae, 0xa4], "Espressif (IoT)"),
            ([0x40, 0xf5, 0x20], "Espressif (IoT)"),
            ([0x70, 0xb3, 0xd5], "IEEE Registration Authority"),
            ([0x00, 0x1a, 0x79], "MediaTek / CPE"),
            ([0x6c, 0x5a, 0xb0], "OnePlus Technology"),
            ([0x94, 0x65, 0x2d], "OnePlus Technology"),
            ([0x44, 0x65, 0x0d], "Amazon Technologies"),
            ([0x74, 0xc2, 0x46], "Amazon Technologies"),
            ([0xb0, 0xfc, 0x36], "Amazon Technologies"),
            ([0x70, 0x85, 0xc2], "ASRock Incorporation"),
            ([0x18, 0xc0, 0x4d], "GIGA-BYTE Technology"),
            ([0xd8, 0xbb, 0xc1], "Micro-Star Intl (MSI)"),
            ([0x38, 0xf9, 0xd3], "Apple, Inc."),
            ([0x00, 0x04, 0x4b], "NVIDIA Corporation"),
            ([0x48, 0xb0, 0x2d], "NVIDIA Corporation"),
        ];
        for (oui, vendor) in builtin {
            prefixes.insert(*oui, (*vendor).to_string());
        }
        Self { prefixes }
    }

    /// Optionally import additional OUI entries from a Wireshark `manuf` or IEEE `oui.txt` file.
    pub fn load_manuf_file(&mut self, path: &Path) -> std::io::Result<usize> {
        let content = fs::read_to_string(path)?;
        let mut added = 0usize;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(prefix_str) = parts.next() else {
                continue;
            };
            if prefix_str.contains('/') {
                continue;
            }
            let Some(oui) = parse_oui_prefix(prefix_str) else {
                continue;
            };
            let rest: Vec<&str> = parts.collect();
            if rest.is_empty() {
                continue;
            }
            let vendor = if rest.len() > 1 {
                rest[1..].join(" ")
            } else {
                rest[0].to_string()
            };
            self.prefixes.insert(oui, vendor);
            added += 1;
        }
        Ok(added)
    }

    /// Returns `(vendor_label, is_randomized_locally_administered)`.
    pub fn lookup(&self, mac: [u8; 6]) -> (Option<String>, bool) {
        if (mac[0] & 0x01) != 0 {
            return (Some("Multicast / Broadcast".to_string()), false);
        }
        let is_local_admin = (mac[0] & 0x02) != 0;
        let prefix = [mac[0], mac[1], mac[2]];
        if let Some(vendor) = self.prefixes.get(&prefix) {
            return (Some(vendor.clone()), is_local_admin);
        }
        if is_local_admin {
            return (
                Some("Randomized / Locally Administered MAC".to_string()),
                true,
            );
        }
        (None, false)
    }
}

fn parse_oui_prefix(s: &str) -> Option<[u8; 3]> {
    let cleaned = s.replace([':', '-'], "");
    if cleaned.len() < 6 {
        return None;
    }
    let b0 = u8::from_str_radix(&cleaned[0..2], 16).ok()?;
    let b1 = u8::from_str_radix(&cleaned[2..4], 16).ok()?;
    let b2 = u8::from_str_radix(&cleaned[4..6], 16).ok()?;
    Some([b0, b1, b2])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_zyxel_and_randomized_macs() {
        let db = MacVendorDb::default();
        let (zyxel, rand1) = db.lookup([0x30, 0x15, 0x77, 0x00, 0x00, 0x01]);
        assert_eq!(zyxel.as_deref(), Some("Zyxel Communications"));
        assert!(!rand1);

        let (rand_vendor, rand2) = db.lookup([0xda, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(
            rand_vendor.as_deref(),
            Some("Randomized / Locally Administered MAC")
        );
        assert!(rand2);
    }
}
