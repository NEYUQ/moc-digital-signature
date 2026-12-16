//! Nhận diện nhà cung cấp dịch vụ chứng thực chữ ký số (CA) tại Việt Nam.

use serde::{Deserialize, Serialize};

/// Nhà cung cấp dịch vụ chứng thực chữ ký số (CA) tại Việt Nam.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Vendor {
    Vnpt,
    Viettel,
    Bkav,
    Fpt,
    Misa,
    Ca2,
    NewCa,
    EasyCa,
    SafeCa,
    VinaCa,
    Cmc,
    TrustCa,
    Efy,
    SmartSign,
    /// Ban Cơ yếu Chính phủ — chứng thư số chuyên dùng cho cơ quan Đảng, Nhà nước.
    #[serde(alias = "GovCa")]
    Vgca,
    Other,
}

impl Vendor {
    /// Mọi nhà cung cấp (trừ `Other`), theo thứ tự hiển thị.
    pub const ALL: &'static [Vendor] = &[
        Vendor::Vgca,
        Vendor::Vnpt,
        Vendor::Viettel,
        Vendor::Bkav,
        Vendor::Fpt,
        Vendor::Misa,
        Vendor::Ca2,
        Vendor::NewCa,
        Vendor::EasyCa,
        Vendor::SafeCa,
        Vendor::VinaCa,
        Vendor::Cmc,
        Vendor::TrustCa,
        Vendor::Efy,
        Vendor::SmartSign,
    ];

    pub fn short(&self) -> &'static str {
        match self {
            Vendor::Vnpt => "VNPT-CA",
            Vendor::Viettel => "Viettel-CA",
            Vendor::Bkav => "BKAV-CA",
            Vendor::Fpt => "FPT-CA",
            Vendor::Misa => "MISA-CA",
            Vendor::Ca2 => "CA2",
            Vendor::NewCa => "NewCA",
            Vendor::EasyCa => "EasyCA",
            Vendor::SafeCa => "SAFE-CA",
            Vendor::VinaCa => "Vina-CA",
            Vendor::Cmc => "CMC-CA",
            Vendor::TrustCa => "TrustCA",
            Vendor::Efy => "EFY-CA",
            Vendor::SmartSign => "SmartSign",
            Vendor::Vgca => "VGCA",
            Vendor::Other => "Khác",
        }
    }

    /// Màu nhận diện (RGB) — chỉ để phân biệt trực quan, không phải logo.
    pub fn tint(&self) -> u32 {
        match self {
            Vendor::Vnpt => 0x1D5FBF,
            Vendor::Viettel => 0x0E8A7D,
            Vendor::Bkav => 0x2F6B3A,
            Vendor::Fpt => 0xC2571A,
            Vendor::Misa => 0x2C6E9E,
            Vendor::Ca2 => 0x6B4FA0,
            Vendor::NewCa => 0x8A6D1F,
            Vendor::Vgca => 0x9E2A2B,
            _ => 0x5C5A55,
        }
    }

    pub fn detect(issuer: &str) -> Vendor {
        let s = issuer.to_uppercase();
        let has = |k: &str| s.contains(k);
        if has("VNPT") {
            Vendor::Vnpt
        } else if has("VIETTEL") {
            Vendor::Viettel
        } else if has("BKAV") {
            Vendor::Bkav
        } else if has("FPT") {
            Vendor::Fpt
        } else if has("MISA") {
            Vendor::Misa
        } else if has("NACENCOMM") || has("CA2") {
            Vendor::Ca2
        } else if has("NEWTEL") || has("NEWCA") || has("NEW-CA") {
            Vendor::NewCa
        } else if has("EASYCA") || has("EASY-CA") || has("EASY CA") {
            Vendor::EasyCa
        } else if has("SAFE-CA") || has("SAFECA") {
            Vendor::SafeCa
        } else if has("VINA-CA") || has("VINACA") {
            Vendor::VinaCa
        } else if has("CMC") {
            Vendor::Cmc
        } else if has("TRUST-CA") || has("TRUSTCA") {
            Vendor::TrustCa
        } else if has("EFY") {
            Vendor::Efy
        } else if has("SMARTSIGN") {
            Vendor::SmartSign
        } else if ["VGCA", "CƠ YẾU", "CO YEU", "CHÍNH PHỦ", "CHINH PHU", "CHUYÊN DÙNG", "CHUYEN DUNG", "GOVERNMENT"]
            .iter()
            .any(|k| has(k))
        {
            Vendor::Vgca
        } else {
            Vendor::Other
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_detect() {
        assert_eq!(Vendor::detect("VNPT Certification Authority"), Vendor::Vnpt);
        assert_eq!(Vendor::detect("Viettel-CA SHA-256"), Vendor::Viettel);
        assert_eq!(Vendor::detect("CA2 - NACENCOMM SCT"), Vendor::Ca2);
        assert_eq!(Vendor::detect("Unknown Root"), Vendor::Other);
        assert_eq!(Vendor::detect("VN Ban Cơ yếu Chính phủ CA phục vụ các cơ quan Đảng và Nhà nước G2"), Vendor::Vgca);
        assert_eq!(Vendor::detect("RootCA chuyên dùng Chính phủ G2"), Vendor::Vgca);
    }
}
