//! What an application settles once for all of easyssf in it, see [`SsfSettings`].

use std::fmt;

use crate::event_types::{self, SsfEventFamily};

/// What an application settles once for all of easyssf in it, for its receiver and its
/// transmitter alike: so far the event types of its own, the
/// [families](SsfEventFamily::register) and [aliases](event_types::register_alias). Immutable.
///
/// An integration reads these settings from its configuration where it is not the one of a
/// receiver or of a transmitter, `easyssf-receiver` at `easyssf.*`, and [applies](Self::apply)
/// them before anything resolves an event type. Applying them twice, by the receiver and by the
/// transmitter of one application for instance, is the same as applying them once.
///
/// ```
/// use easyssf_core::settings::SsfSettings;
///
/// SsfSettings::builder()
///     .event_family("acme", "https://events.acme.example/")
///     .event_alias("AcmeLogin", "https://events.acme.example/login")
///     .build()
///     .apply()   // before anything resolves an event type
///     .unwrap();
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsfSettings {
    event_families: Vec<(String, SsfEventFamilySetting)>,
    event_aliases: Vec<(String, String)>,
}

impl SsfSettings {
    /// A builder without a setting.
    pub fn builder() -> SsfSettingsBuilder {
        SsfSettingsBuilder::default()
    }

    /// The families of event types of the application by their name, in the order they were
    /// given.
    pub fn event_families(&self) -> &[(String, SsfEventFamilySetting)] {
        &self.event_families
    }

    /// The aliases of event types of the application: their URIs by the alias, in the order they
    /// were given.
    pub fn event_aliases(&self) -> &[(String, String)] {
        &self.event_aliases
    }

    /// Makes the settings those of the application: registers the families, each with its event
    /// types, then the aliases, in the order they were given. What is registered with the same value already is left as it
    /// is.
    ///
    /// # Errors
    ///
    /// For the first setting that is refused, a family with the name or the namespace of another
    /// or an alias that is taken for instance; what came before it stays registered. Where an
    /// event type of a family is refused, the entry is the family and the value the event type.
    pub fn apply(&self) -> Result<(), SsfSettingsError> {
        for (name, family) in &self.event_families {
            let failed = |value: &str, e: event_types::SsfEventTypeError| {
                SsfSettingsError::new(SsfSetting::EventFamily, name, value, e.to_string())
            };
            let registered =
                SsfEventFamily::register(name, &family.namespace).map_err(|e| failed(&family.namespace, e))?;
            for event_type in &family.event_types {
                registered
                    .register_event_types(&[event_type])
                    .map_err(|e| failed(event_type, e))?;
            }
        }
        for (alias, uri) in &self.event_aliases {
            event_types::register_alias(alias, uri)
                .map_err(|e| SsfSettingsError::new(SsfSetting::EventAlias, alias, uri, e.to_string()))?;
        }
        Ok(())
    }
}

/// A family of event types of the application, as [`SsfSettings`] has it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsfEventFamilySetting {
    namespace: String,
    event_types: Vec<String>,
}

impl SsfEventFamilySetting {
    /// What the URIs of the event types of the family begin with.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The names of the event types of the family, as they end their URIs; each gets the alias
    /// [`SsfEventFamily::alias_of`] makes of it.
    pub fn event_types(&self) -> &[String] {
        &self.event_types
    }
}

/// Builds [`SsfSettings`]. Whether a family or an alias can be registered is told by
/// [`SsfSettings::apply`], as it depends on what is registered then.
#[derive(Debug, Clone, Default)]
pub struct SsfSettingsBuilder {
    settings: SsfSettings,
}

fn put<V>(entries: &mut Vec<(String, V)>, name: String, value: V) {
    match entries.iter_mut().find(|(known, _)| *known == name) {
        Some(entry) => entry.1 = value,
        None => entries.push((name, value)),
    }
}

impl SsfSettingsBuilder {
    /// A family of event types: the name a configuration refers to it by and what the event type
    /// URIs of the family begin with, see [`SsfEventFamily::register`]. A name given before gets
    /// the new namespace, and no event types.
    pub fn event_family(self, name: impl Into<String>, namespace: impl Into<String>) -> Self {
        self.event_family_with_event_types(name, namespace, Vec::<String>::new())
    }

    /// A family of event types with the names of its event types, as they end their URIs, see
    /// [`SsfEventFamily::register_event_types`]. A name given before gets the new namespace and
    /// event types.
    pub fn event_family_with_event_types<T: Into<String>>(
        mut self,
        name: impl Into<String>,
        namespace: impl Into<String>,
        event_types: impl IntoIterator<Item = T>,
    ) -> Self {
        let family = SsfEventFamilySetting {
            namespace: namespace.into(),
            event_types: event_types.into_iter().map(Into::into).collect(),
        };
        put(&mut self.settings.event_families, name.into(), family);
        self
    }

    /// Families by their name, added to the ones given before.
    pub fn event_families<N: Into<String>, V: Into<String>>(
        mut self,
        event_families: impl IntoIterator<Item = (N, V)>,
    ) -> Self {
        for (name, namespace) in event_families {
            self = self.event_family(name, namespace);
        }
        self
    }

    /// An alias and the event type URI it stands for, see [`event_types::register_alias`]. An
    /// alias given before gets the new URI.
    pub fn event_alias(mut self, alias: impl Into<String>, uri: impl Into<String>) -> Self {
        put(&mut self.settings.event_aliases, alias.into(), uri.into());
        self
    }

    /// Event type URIs by their alias, added to the ones given before.
    pub fn event_aliases<N: Into<String>, V: Into<String>>(
        mut self,
        event_aliases: impl IntoIterator<Item = (N, V)>,
    ) -> Self {
        for (alias, uri) in event_aliases {
            self = self.event_alias(alias, uri);
        }
        self
    }

    /// The settings.
    pub fn build(self) -> SsfSettings {
        self.settings
    }
}

/// The settings of [`SsfSettings`] that can be wrong. An integration maps each onto the name the
/// setting has in its configuration, with a `match` that names them all: the enum is not
/// `#[non_exhaustive]`, so that a value that is added here does not compile there until it has a
/// name, which is wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsfSetting {
    /// A family of event types, by its name.
    EventFamily,
    /// An alias of an event type.
    EventAlias,
}

/// A setting of [`SsfSettings`] that cannot be: names the setting and its entry, so that an
/// integration can say it with the name the setting has in its configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfSettingsError {
    setting: SsfSetting,
    name: String,
    value: String,
    message: String,
}

impl SsfSettingsError {
    fn new(setting: SsfSetting, name: &str, value: &str, message: String) -> Self {
        Self {
            setting,
            name: name.to_owned(),
            value: value.to_owned(),
            message,
        }
    }

    /// The setting that is wrong.
    pub fn setting(&self) -> SsfSetting {
        self.setting
    }

    /// Which entry of the setting is wrong: the name of the family, the alias.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value that was refused: the namespace of the family, the URI of the alias.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Display for SsfSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SsfSettingsError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_family_that_is_refused() {
        let settings = SsfSettings::builder()
            .event_family("settings-mine", SsfEventFamily::CAEP.namespace())
            .build();

        let error = settings.apply().unwrap_err();

        assert_eq!(error.setting(), SsfSetting::EventFamily);
        assert_eq!(error.name(), "settings-mine");
        assert_eq!(error.value(), SsfEventFamily::CAEP.namespace());
        assert!(error.to_string().contains("CAEP"), "{error}");
        assert_eq!(SsfEventFamily::named("settings-mine"), None);
    }

    #[test]
    fn names_the_alias_that_is_refused() {
        let settings = SsfSettings::builder()
            .event_alias("CaepSessionRevoked", "https://settings.acme.example/events/other")
            .build();

        let error = settings.apply().unwrap_err();

        assert_eq!(error.setting(), SsfSetting::EventAlias);
        assert_eq!(error.name(), "CaepSessionRevoked");
        assert_eq!(error.value(), "https://settings.acme.example/events/other");
    }

    #[test]
    fn refuses_an_alias_with_the_name_of_a_family_of_the_same_settings() {
        // families first: an alias with the name of a family is refused, whatever the order they
        // were given in
        let settings = SsfSettings::builder()
            .event_alias("settings-clash", "https://settings.clash.example/events/one")
            .event_family("settings-clash", "https://settings.clash.example/events/")
            .build();

        let error = settings.apply().unwrap_err();

        assert_eq!(error.setting(), SsfSetting::EventAlias);
    }

    #[test]
    fn names_the_family_whose_event_type_is_refused() {
        // its event type "change" would be CaepCredentialChange, which CAEP has
        let settings = SsfSettings::builder()
            .event_family_with_event_types("caep-credential", "urn:settings:caep-credential:", ["ok", "change"])
            .build();

        let error = settings.apply().unwrap_err();

        assert_eq!(error.setting(), SsfSetting::EventFamily);
        assert_eq!(error.name(), "caep-credential");
        assert_eq!(error.value(), "change");
        assert!(error.to_string().contains("CaepCredentialChange"), "{error}");
        // what came before it stays registered
        assert_eq!(
            event_types::resolve("CaepCredentialOk"),
            "urn:settings:caep-credential:ok"
        );
    }

    #[test]
    fn family_is_registered_with_its_event_types_and_their_aliases() {
        let settings = SsfSettings::builder()
            .event_family_with_event_types("settings-fleet", "urn:settings:fleet:", ["parked", "moved"])
            .build();
        assert_eq!(settings.event_families()[0].1.event_types(), ["parked", "moved"]);

        settings.apply().unwrap();

        assert_eq!(event_types::resolve("SettingsFleetParked"), "urn:settings:fleet:parked");
        assert_eq!(
            event_types::resolve_all(&["settings-fleet"]).unwrap(),
            ["urn:settings:fleet:moved", "urn:settings:fleet:parked"]
        );
    }

    #[test]
    fn applies_families_and_aliases_and_does_so_again_without_harm() {
        let settings = SsfSettings::builder()
            .event_family("settings-acme", "https://settings.acme.example/events/")
            .event_aliases([("SettingsAcmeLogin", "https://settings.acme.example/events/login")])
            .build();

        settings.apply().unwrap();
        settings.apply().unwrap();

        let family = SsfEventFamily::named("settings-acme").expect("the family is registered");
        assert_eq!(event_types::family_of("SettingsAcmeLogin"), Some(family));
        assert_eq!(
            event_types::resolve("SettingsAcmeLogin"),
            "https://settings.acme.example/events/login"
        );
    }

    #[test]
    fn keeps_the_order_and_the_last_value_of_a_name() {
        let settings = SsfSettings::builder()
            .event_family("b", "urn:b:")
            .event_family("a", "urn:a:")
            .event_family("b", "urn:b2:")
            .build();

        let families: Vec<(&str, &str)> = settings
            .event_families()
            .iter()
            .map(|(name, family)| (name.as_str(), family.namespace()))
            .collect();
        assert_eq!(families, [("b", "urn:b2:"), ("a", "urn:a:")]);
        assert!(settings.event_aliases().is_empty());
    }
}
