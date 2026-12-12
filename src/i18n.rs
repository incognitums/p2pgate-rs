#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    En,
    Th,
}

impl Language {
    pub fn parse(raw: Option<&str>) -> Option<Self> {
        let val = raw?.trim().to_ascii_lowercase();
        if val == "th" || val.starts_with("th_") || val.starts_with("th-") {
            Some(Self::Th)
        } else if val == "en" || val.starts_with("en_") || val.starts_with("en-") {
            Some(Self::En)
        } else {
            None
        }
    }

    pub fn detect() -> Self {
        if let Ok(explicit) = std::env::var("P2PGATE_LANG") {
            if let Some(lang) = Self::parse(Some(&explicit)) {
                return lang;
            }
        }
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(key) {
                if let Some(lang) = Self::parse(Some(&val)) {
                    return lang;
                }
            }
        }
        Self::En
    }
}

pub fn t<'a>(lang: Language, th: &'a str, en: &'a str) -> &'a str {
    match lang {
        Language::Th => th,
        Language::En => en,
    }
}
