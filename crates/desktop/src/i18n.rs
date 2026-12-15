use eframe::egui;
use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Language {
    #[default]
    En,
    ZhCn,
}

impl Language {
    pub const fn is_en(self) -> bool {
        matches!(self, Self::En)
    }
}

#[cfg(not(test))]
static CURRENT_LANGUAGE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(test)]
fn lang_key() -> egui::Id {
    egui::Id::new("pakt-ui-language")
}

pub fn set(ctx: &egui::Context, language: Language) {
    #[cfg(test)]
    {
        ctx.data_mut(|d| d.insert_temp(lang_key(), language));
    }
    #[cfg(not(test))]
    {
        let _ = ctx;
        let encoded = match language {
            Language::En => 0,
            Language::ZhCn => 1,
        };
        CURRENT_LANGUAGE.store(encoded, std::sync::atomic::Ordering::Relaxed);
    }
}

pub fn current(ctx: &egui::Context) -> Language {
    #[cfg(test)]
    {
        // Legacy headless unit tests that construct `egui::Context::default()` without
        // running `presentation::load` / `i18n::set` preserve their Chinese assertions;
        // storing per-Context in tests also keeps parallel tests isolated and lets
        // AccessKit-enabled tests catch any accidental `i18n::current(ui.ctx())`
        // inside a `widget_info` closure.
        ctx.data(|d| d.get_temp::<Language>(lang_key()))
            .unwrap_or(Language::ZhCn)
    }
    #[cfg(not(test))]
    {
        let _ = ctx;
        match CURRENT_LANGUAGE.load(std::sync::atomic::Ordering::Relaxed) {
            1 => Language::ZhCn,
            _ => Language::En,
        }
    }
}

#[inline]
pub fn is_en(ctx: &egui::Context) -> bool {
    current(ctx).is_en()
}

#[inline]
pub fn tr<'a>(ctx: &egui::Context, en: &'a str, zh: &'a str) -> &'a str {
    t(current(ctx), en, zh)
}

#[inline]
pub const fn t<'a>(language: Language, en: &'a str, zh: &'a str) -> &'a str {
    match language {
        Language::En => en,
        Language::ZhCn => zh,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_default_and_serde_roundtrip() {
        assert_eq!(Language::default(), Language::En);
        assert!(Language::En.is_en());
        assert!(!Language::ZhCn.is_en());

        assert_eq!(serde_json::to_string(&Language::En).unwrap(), r#""en""#);
        assert_eq!(
            serde_json::to_string(&Language::ZhCn).unwrap(),
            r#""zh-cn""#
        );
        assert_eq!(
            serde_json::from_str::<Language>(r#""en""#).unwrap(),
            Language::En
        );
        assert_eq!(
            serde_json::from_str::<Language>(r#""zh-cn""#).unwrap(),
            Language::ZhCn
        );
        assert!(serde_json::from_str::<Language>(r#""fr""#).is_err());
    }

    #[test]
    fn context_language_switches_and_translates_immediately() {
        let ctx = egui::Context::default();
        // Legacy test context without `presentation::load` falls back to ZhCn.
        assert_eq!(current(&ctx), Language::ZhCn);
        assert!(!is_en(&ctx));
        assert_eq!(tr(&ctx, "Settings", "设置"), "设置");

        set(&ctx, Language::En);
        assert_eq!(current(&ctx), Language::En);
        assert!(is_en(&ctx));
        assert_eq!(tr(&ctx, "Settings", "设置"), "Settings");

        set(&ctx, Language::ZhCn);
        assert_eq!(current(&ctx), Language::ZhCn);
        assert_eq!(t(Language::En, "Packets", "报文"), "Packets");
        assert_eq!(t(Language::ZhCn, "Packets", "报文"), "报文");
    }
}
