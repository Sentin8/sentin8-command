// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Validate the environment blueprint envelope described in `DESIGN.md`.
//!
//! See the Data Model section. Owner policy and environment resolution are
//! outside this module.

use std::collections::{BTreeMap, HashSet};

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

/// In-memory accepted blueprint and revision for a target-bound draft.
///
/// This value neither authorizes access nor persists the draft. A storage
/// adapter must enforce revision checks atomically when saving updates.
///
/// # Examples
///
/// ```
/// use sentin8_command_server::blueprint::{BlueprintDraft, EnvironmentBlueprint};
/// let input = r#"{"apiVersion":"sentin8.io/environment/v1","kind":"EnvironmentBlueprint",
///     "target":{"deployment":"main","organization":"acme","environment":"sandbox"}}"#;
/// let draft = BlueprintDraft::new(EnvironmentBlueprint::parse_json(input).unwrap());
/// assert_eq!(draft.revision(), 0);
/// ```
#[derive(Serialize)]
pub struct BlueprintDraft {
    revision: u64,
    blueprint: EnvironmentBlueprint,
}

impl BlueprintDraft {
    /// Start a draft at revision zero using an already validated blueprint.
    ///
    /// # Examples
    ///
    /// ```
    /// use sentin8_command_server::blueprint::{BlueprintDraft, EnvironmentBlueprint};
    /// let input = r#"{"apiVersion":"sentin8.io/environment/v1","kind":"EnvironmentBlueprint",
    ///     "target":{"deployment":"main","organization":"acme","environment":"sandbox"}}"#;
    /// assert_eq!(BlueprintDraft::new(EnvironmentBlueprint::parse_json(input).unwrap()).revision(), 0);
    /// ```
    pub fn new(blueprint: EnvironmentBlueprint) -> Self {
        Self {
            revision: 0,
            blueprint,
        }
    }

    /// Restore a validated draft from authoritative Command storage.
    ///
    /// # Examples
    ///
    /// ```
    /// use sentin8_command_server::blueprint::{BlueprintDraft, EnvironmentBlueprint};
    /// let input = r#"{"apiVersion":"sentin8.io/environment/v1","kind":"EnvironmentBlueprint",
    ///     "target":{"deployment":"main","organization":"acme","environment":"sandbox"}}"#;
    /// let draft = BlueprintDraft::restore(3, EnvironmentBlueprint::parse_json(input).unwrap());
    /// assert_eq!(draft.revision(), 3);
    /// ```
    pub fn restore(revision: u64, blueprint: EnvironmentBlueprint) -> Self {
        Self {
            revision,
            blueprint,
        }
    }

    /// Return the accepted revision for optimistic concurrency checks.
    ///
    /// # Examples
    ///
    /// ```
    /// use sentin8_command_server::blueprint::{BlueprintDraft, EnvironmentBlueprint};
    /// let input = r#"{"apiVersion":"sentin8.io/environment/v1","kind":"EnvironmentBlueprint",
    ///     "target":{"deployment":"main","organization":"acme","environment":"sandbox"}}"#;
    /// let draft = BlueprintDraft::new(EnvironmentBlueprint::parse_json(input).unwrap());
    /// assert_eq!(draft.revision(), 0);
    /// ```
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Borrow the accepted blueprint without exposing mutation.
    ///
    /// # Examples
    ///
    /// ```
    /// use sentin8_command_server::blueprint::{BlueprintDraft, EnvironmentBlueprint};
    /// let input = r#"{"apiVersion":"sentin8.io/environment/v1","kind":"EnvironmentBlueprint",
    ///     "target":{"deployment":"main","organization":"acme","environment":"sandbox"}}"#;
    /// let draft = BlueprintDraft::new(EnvironmentBlueprint::parse_json(input).unwrap());
    /// assert!(serde_json::to_string(draft.accepted()).is_ok());
    /// ```
    pub fn accepted(&self) -> &EnvironmentBlueprint {
        &self.blueprint
    }

    /// Replace the accepted blueprint with a cumulative candidate.
    ///
    /// Omission is not a removal instruction. This checks only the local
    /// draft and does not execute or authorize any proposed change.
    ///
    /// # Examples
    ///
    /// ```
    /// use sentin8_command_server::blueprint::{BlueprintDraft, EnvironmentBlueprint};
    /// let input = r#"{"apiVersion":"sentin8.io/environment/v1","kind":"EnvironmentBlueprint",
    ///     "target":{"deployment":"main","organization":"acme","environment":"sandbox"}}"#;
    /// let mut draft = BlueprintDraft::new(EnvironmentBlueprint::parse_json(input).unwrap());
    /// assert!(draft.accept(1, input).is_err());
    /// assert_eq!(draft.revision(), 0);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error without modifying the accepted draft if the revision
    /// is stale or exhausted, or the candidate is invalid, incomplete, or
    /// bound to a different target.
    pub fn accept(&mut self, expected_revision: u64, input: &str) -> Result<()> {
        ensure!(self.revision == expected_revision, "stale draft revision");
        let candidate = EnvironmentBlueprint::parse_json(input)?;
        let accepted = &self.blueprint.0;
        let proposed = &candidate.0;
        ensure!(
            accepted.target == proposed.target,
            "draft target cannot change"
        );

        for (key, service) in &accepted.services {
            let proposed_service = proposed
                .services
                .get(key)
                .ok_or_else(|| anyhow::anyhow!("candidate omitted an accepted service"))?;
            ensure!(
                service.enabled.is_none() || proposed_service.enabled.is_some(),
                "candidate omitted an accepted service flag"
            );
            ensure!(
                service
                    .settings
                    .keys()
                    .all(|key| proposed_service.settings.contains_key(key)),
                "candidate omitted an accepted owner setting"
            );
        }
        for (key, role) in &accepted.roles {
            let proposed_role = proposed
                .roles
                .get(key)
                .ok_or_else(|| anyhow::anyhow!("candidate omitted an accepted role"))?;
            let proposed_operations: HashSet<_> = proposed_role.allow.iter().collect();
            ensure!(
                role.allow
                    .iter()
                    .all(|operation| proposed_operations.contains(operation)),
                "candidate omitted an accepted role operation"
            );
        }
        let proposed_rules: HashSet<_> = proposed.rules.iter().collect();
        ensure!(
            accepted
                .rules
                .iter()
                .all(|rule| proposed_rules.contains(rule)),
            "candidate omitted an accepted rule"
        );

        let next = self
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("draft revision exhausted"))?;
        self.blueprint = candidate;
        self.revision = next;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlueprintDocument {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    target: Target,
    #[serde(
        default,
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    services: BTreeMap<String, Service>,
    #[serde(
        default,
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    roles: BTreeMap<String, Role>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<Rule>,
}

/// A parsed environment blueprint whose envelope has passed local validation.
///
/// Parsing performs no network requests, permission checks, or mutations.
/// Owner-defined settings still require owner validation before planning.
///
/// # Examples
///
/// ```
/// use sentin8_command_server::blueprint::EnvironmentBlueprint;
///
/// let input = r#"{"apiVersion":"sentin8.io/environment/v1","kind":"EnvironmentBlueprint",
///     "target":{"deployment":"main","organization":"acme","environment":"sandbox"}}"#;
/// assert!(EnvironmentBlueprint::parse_json(input).is_ok());
/// ```
#[derive(Serialize)]
#[serde(transparent)]
pub struct EnvironmentBlueprint(BlueprintDocument);

impl EnvironmentBlueprint {
    /// Parse a JSON blueprint and validate its version, keys, and envelope.
    ///
    /// # Examples
    ///
    /// ```
    /// use sentin8_command_server::blueprint::EnvironmentBlueprint;
    /// assert!(EnvironmentBlueprint::parse_json("null").is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error for malformed JSON, unknown fields, duplicate entries,
    /// unsupported versions, or invalid target and operation identifiers.
    pub fn parse_json(input: &str) -> Result<Self> {
        let document: BlueprintDocument = serde_json::from_str(input)?;
        ensure!(
            document.api_version == "sentin8.io/environment/v1"
                && document.kind == "EnvironmentBlueprint",
            "unsupported blueprint version or kind"
        );
        for (field, value) in [
            ("deployment", &document.target.deployment),
            ("organization", &document.target.organization),
            ("environment", &document.target.environment),
        ] {
            ensure!(is_slug(value), "invalid blueprint target {field}");
        }
        for service in document.services.keys() {
            ensure!(is_key(service, 2), "invalid service key");
        }
        for (role_name, role) in &document.roles {
            ensure!(is_slug(role_name), "invalid role key");
            let mut seen = HashSet::new();
            for operation in &role.allow {
                ensure!(is_key(operation, 4), "invalid role operation key");
                ensure!(seen.insert(operation), "duplicate role operation key");
            }
        }
        let mut rules = HashSet::new();
        for rule in &document.rules {
            ensure!(is_key(&rule.operation, 4), "invalid rule operation key");
            ensure!(is_slug(&rule.constraint), "invalid rule constraint");
            ensure!(
                rules.insert((&rule.operation, &rule.constraint)),
                "duplicate blueprint rule"
            );
        }
        Ok(Self(document))
    }

    /// Return owned service-setting maps for deterministic planning.
    pub fn services_view(&self) -> BTreeMap<String, BTreeMap<String, serde_json::Value>> {
        self.0
            .services
            .iter()
            .map(|(service, value)| (service.clone(), value.settings.clone()))
            .collect()
    }

    /// Return role operation grants for owner preflight.
    pub fn roles_view(&self) -> BTreeMap<String, Vec<String>> {
        self.0
            .roles
            .iter()
            .map(|(role, value)| (role.clone(), value.allow.clone()))
            .collect()
    }

    /// Return operation constraints for owner preflight.
    pub fn rules_view(&self) -> Vec<(String, String)> {
        self.0
            .rules
            .iter()
            .map(|rule| (rule.operation.clone(), rule.constraint.clone()))
            .collect()
    }

    /// Compare explicitly requested service flags against a snapshot.
    ///
    /// The snapshot must identify the same deployment, organization, and
    /// environment. The result is ordered by service key. It does not cover
    /// roles, rules, or owner settings, and is not an executable plan.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use sentin8_command_server::blueprint::EnvironmentBlueprint;
    ///
    /// let blueprint = EnvironmentBlueprint::parse_json(r#"{
    ///   "apiVersion":"sentin8.io/environment/v1", "kind":"EnvironmentBlueprint",
    ///   "target":{"deployment":"main","organization":"acme","environment":"sandbox"},
    ///   "services":{"example:mail":{"enabled":false}}
    /// }"#).unwrap();
    /// let current = BTreeMap::from([("example:mail".into(), true)]);
    /// let changes = blueprint.service_flag_diff("main", "acme", "sandbox", &current).unwrap();
    /// assert_eq!(changes, vec![("example:mail", true, false)]);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot target differs or the current state
    /// of an explicitly requested service is unknown.
    pub fn service_flag_diff(
        &self,
        deployment: &str,
        organization: &str,
        environment: &str,
        current: &BTreeMap<String, bool>,
    ) -> Result<Vec<(&str, bool, bool)>> {
        let target = &self.0.target;
        ensure!(
            target.deployment == deployment
                && target.organization == organization
                && target.environment == environment,
            "service snapshot target does not match blueprint target"
        );

        let mut changes = Vec::new();
        for (service_key, service) in &self.0.services {
            let Some(desired) = service.enabled else {
                continue;
            };
            let previous = current
                .get(service_key)
                .copied()
                .ok_or_else(|| anyhow::anyhow!("current service flag is unknown: {service_key}"))?;
            if previous != desired {
                changes.push((service_key.as_str(), previous, desired));
            }
        }
        Ok(changes)
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Target {
    deployment: String,
    organization: String,
    environment: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    #[serde(
        default,
        deserialize_with = "present_bool",
        skip_serializing_if = "Option::is_none"
    )]
    enabled: Option<bool>,
    #[serde(
        default,
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    settings: BTreeMap<String, serde_json::Value>,
}

fn present_bool<'de, Deserializer>(
    deserializer: Deserializer,
) -> std::result::Result<Option<bool>, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Role {
    allow: Vec<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
struct Rule {
    operation: String,
    constraint: String,
}

fn is_slug(value: &str) -> bool {
    let bytes = value.as_bytes();
    let is_alnum = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    bytes.first().is_some_and(is_alnum)
        && bytes.last().is_some_and(is_alnum)
        && bytes.iter().all(|byte| is_alnum(byte) || *byte == b'-')
}

fn is_key(value: &str, parts: usize) -> bool {
    value.split(':').count() == parts && value.split(':').all(is_slug)
}

fn unique_map<'de, D, V>(deserializer: D) -> std::result::Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Visitor<Value>(std::marker::PhantomData<Value>);

    impl<'de, Value: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<Value> {
        type Value = BTreeMap<String, Value>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an object with unique keys")
        }

        fn visit_map<Access>(
            self,
            mut access: Access,
        ) -> std::result::Result<Self::Value, Access::Error>
        where
            Access: serde::de::MapAccess<'de>,
        {
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = access.next_entry()? {
                if entries.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate blueprint map key"));
                }
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(Visitor(std::marker::PhantomData))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{BlueprintDraft, EnvironmentBlueprint};

    const EXAMPLE: &str = r#"{
        "apiVersion":"sentin8.io/environment/v1", "kind":"EnvironmentBlueprint",
        "target":{"deployment":"main","organization":"acme","environment":"production"},
        "services":{"example:payments":{"enabled":true}},
        "roles":{"auditor":{"allow":["example:payments:instruction:read"]}},
        "rules":[{"operation":"example:payments:instruction:release",
                  "constraint":"distinct-initiator-and-approver"}]
    }"#;

    #[test]
    fn documented_blueprint_shape_is_accepted() {
        assert!(EnvironmentBlueprint::parse_json(EXAMPLE).is_ok());
    }

    #[test]
    fn draft_retains_prior_edits_and_rejects_stale_or_incomplete_turns() {
        let mut draft = BlueprintDraft::new(EnvironmentBlueprint::parse_json(EXAMPLE).unwrap());
        let turn = EXAMPLE.replace(
            r#""enabled":true"#,
            r#""enabled":false,"settings":{"mode":"test"}"#,
        );
        draft.accept(0, &turn).unwrap();
        let expected = serde_json::to_value(&draft).unwrap();
        for (revision, rejected) in [
            (0, turn.clone()),
            (1, EXAMPLE.to_owned()),
            (1, turn.replace("production", "sandbox")),
            (
                1,
                turn.replace(
                    "example:payments:instruction:read",
                    "example:payments:instruction:write",
                ),
            ),
            (1, "{}".to_owned()),
        ] {
            assert!(draft.accept(revision, &rejected).is_err());
            assert_eq!(serde_json::to_value(&draft).unwrap(), expected);
        }

        let next = turn.replace(
            r#"["example:payments:instruction:read"]"#,
            r#"["example:payments:instruction:read","example:payments:instruction:list"]"#,
        );
        draft.accept(1, &next).unwrap();
        assert_eq!(draft.revision(), 2);
        let saved = serde_json::to_value(&draft).unwrap();
        assert_eq!(
            saved["blueprint"]["services"]["example:payments"]["enabled"],
            false
        );
        assert_eq!(
            saved["blueprint"]["roles"]["auditor"]["allow"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn service_flag_diff_reports_only_explicit_changes_in_key_order() {
        let document = EXAMPLE.replace(
            r#""example:payments":{"enabled":true}"#,
            r#""example:payments":{"enabled":true}, "example:omitted":{},
               "example:identity":{"enabled":false}, "example:unchanged":{"enabled":true}"#,
        );
        let blueprint = EnvironmentBlueprint::parse_json(&document).unwrap();
        let current = BTreeMap::from([
            ("example:payments".into(), false),
            ("example:identity".into(), true),
            ("example:unchanged".into(), true),
            ("example:unmanaged".into(), true),
        ]);
        assert_eq!(
            blueprint
                .service_flag_diff("main", "acme", "production", &current)
                .unwrap(),
            vec![
                ("example:identity", true, false),
                ("example:payments", false, true)
            ]
        );
    }

    #[test]
    fn service_flag_diff_rejects_unknown_state_and_other_targets() {
        let blueprint = EnvironmentBlueprint::parse_json(EXAMPLE).unwrap();
        let unknown = blueprint.service_flag_diff("main", "acme", "production", &BTreeMap::new());
        assert!(unknown.unwrap_err().to_string().contains("unknown"));
        let current = BTreeMap::from([("example:payments".into(), true)]);
        for (deployment, org, env) in [
            ("other", "acme", "production"),
            ("main", "other", "production"),
            ("main", "acme", "sandbox"),
        ] {
            let mismatch = blueprint.service_flag_diff(deployment, org, env, &current);
            assert!(mismatch.unwrap_err().to_string().contains("target"));
        }
    }

    #[test]
    fn omission_and_explicit_disable_survive_serialization() {
        for (input, expected) in [
            ("{}", serde_json::json!({})),
            (
                r#"{"enabled":false}"#,
                serde_json::json!({"enabled": false}),
            ),
        ] {
            let document = EXAMPLE.replace(r#"{"enabled":true}"#, input);
            let blueprint = EnvironmentBlueprint::parse_json(&document).unwrap();
            let serialized = serde_json::to_value(blueprint).unwrap();
            assert_eq!(serialized["services"]["example:payments"], expected);
        }
    }

    #[test]
    fn malformed_blueprint_is_rejected() {
        for (before, after) in [
            ("environment/v1", "environment/v2"),
            ("\"production\"", "\"/production\""),
            ("\"services\"", "\"unknown\""),
            ("\"example:payments\"", "\"payments\""),
            ("instruction:read", "read"),
            ("\"enabled\":true", "\"enabled\":null"),
            ("\"enabled\":true", "\"enabled\":true,\"enabled\":false"),
            (
                "\"example:payments\":{\"enabled\":true}",
                "\"example:payments\":{\"enabled\":true},\"example:payments\":{\"enabled\":false}",
            ),
            (
                "\"example:payments:instruction:read\"",
                "\"example:payments:instruction:read\",\"example:payments:instruction:read\"",
            ),
        ] {
            assert!(EnvironmentBlueprint::parse_json(&EXAMPLE.replace(before, after)).is_err());
        }
    }
}
