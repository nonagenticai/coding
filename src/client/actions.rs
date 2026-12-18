//! Catalog-driven CLI surface: `coding actions list`, `coding actions show` and
//! `coding action <id>`.
//!
//! The catalog is fetched from `GET /api/actions` with the same tenant header and bearer token
//! the rest of the client uses. `coding action` maps `--<field> value` flags for primitive
//! catalog fields (or takes a JSON object with `--input <file|->` for complex ones), validates
//! and builds the typed request through `POST /api/actions/build`, then submits the built
//! request to its endpoint. Job-target responses are classified like the web console: a returned
//! job may be top-level (`{id}`) or nested (`{job:{id}}`), a batch endpoint returns
//! `{jobs:[{id}, ...]}` (where `--wait` is refused), an evidence bundle has no job id, and a
//! degraded/unavailable submission returns `{state, reason}` without a job. `--wait` polls one
//! returned job to its terminal verdict; non-job results print and exit 0.
//! Destructive catalog actions refuse to execute without an explicit `--confirm`.
//!
//! Exit codes follow the client contract in [`super`]: 0 success, 1 a check failed, 2 usage or
//! invalid action fields, 3 infrastructure, 130 interrupted.

use std::collections::BTreeSet;
use std::io::Read as _;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{
    ClientError, EXIT_INTERRUPTED, EXIT_OK, RetryPolicy, authorize, read_json, resolve_url,
    send_with_retry,
};

/// Shared remote flags for the catalog commands.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct RemoteArgs {
    /// The app's base URL. Falls back to `CODING_URL`.
    #[arg(long)]
    pub url: Option<String>,
    /// The tenant to attribute the request to. Falls back to `CODING_TENANT`, then `local`.
    #[arg(long)]
    pub tenant: Option<String>,
    /// The licence bearer token. Falls back to `CODING_TOKEN`, `CODING_GATE_TOKEN`, then
    /// `git config coding.token`.
    #[arg(long, env = "CODING_TOKEN")]
    pub token: Option<String>,
}

/// `coding actions list` flags.
#[derive(Debug, clap::Args)]
pub struct ActionsListCmd {
    /// Only actions in this catalog group (e.g. `execution`, `workspace`).
    #[arg(long)]
    pub group: Option<String>,
    /// Only actions with this execution target: `job`, `github`, `workspace` or `session`.
    #[arg(long)]
    pub target: Option<String>,
    /// Print the filtered catalog JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub remote: RemoteArgs,
}

/// `coding actions show <id>` flags.
#[derive(Debug, clap::Args)]
pub struct ActionsShowCmd {
    /// Catalog action id, e.g. `job.test`.
    pub id: String,
    /// Print the catalog entry as JSON.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub remote: RemoteArgs,
}

/// `coding actions <list|show>` subcommands.
#[derive(Debug, clap::Args)]
pub struct ActionsCmd {
    #[command(subcommand)]
    pub action: ActionsAction,
}

/// The `coding actions` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum ActionsAction {
    /// List catalog actions as a table (or JSON with `--json`).
    List(ActionsListCmd),
    /// Show one action's description and typed fields from the catalog.
    Show(ActionsShowCmd),
}

/// `coding action <id> ...` arguments.
#[derive(Debug, clap::Args)]
#[command(disable_help_flag = true)]
pub struct ActionCmd {
    /// Catalog action id, e.g. `job.test`.
    pub id: String,
    /// Everything after the id, parsed against the catalog fields: `--input <file|->`,
    /// `--<field> <value>`, `--json`, `--wait`, `--confirm`, `--url`, `--tenant`, `--token`,
    /// `--help`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
    pub rest: Vec<String>,
}

/// One catalog action as served by `GET /api/actions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogAction {
    /// Stable dotted identifier.
    pub id: String,
    /// Catalog group.
    pub group: String,
    /// Short human title.
    #[serde(default)]
    pub title: String,
    /// Description of the action.
    #[serde(default)]
    pub description: String,
    /// Execution target: `job`, `github`, `workspace` or `session`.
    pub target: String,
    /// Typed binding (preserved verbatim for `--json` output).
    #[serde(default)]
    pub binding: Value,
    /// Whether the action needs a repository.
    #[serde(default)]
    pub requires_repo: bool,
    /// Whether the action needs a source tree.
    #[serde(default)]
    pub requires_source: bool,
    /// Whether the action writes to a workspace, repository or external system.
    #[serde(default)]
    pub destructive: bool,
    /// Endpoint the builder produces.
    pub endpoint: CatalogEndpoint,
    /// Typed form fields.
    #[serde(default)]
    pub fields: Vec<CatalogField>,
}

/// Endpoint metadata on a catalog entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEndpoint {
    /// HTTP method.
    pub method: String,
    /// Static route path.
    pub path: String,
}

/// One typed field descriptor from the catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogField {
    /// Field name.
    pub name: String,
    /// Short label.
    #[serde(default)]
    pub title: String,
    /// Help text.
    #[serde(default)]
    pub description: String,
    /// Wire field kind (`string`, `integer`, `boolean`, `enum`, `list`, `source`, `edits`, ...).
    pub kind: String,
    /// Allowed values for an enum field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    /// Whether the field must be present.
    #[serde(default)]
    pub required: bool,
    /// Default value applied when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    /// Bounds on the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Value>,
    /// Item kind for a list field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_kind: Option<String>,
}

/// The catalog document served by `GET /api/actions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogDoc {
    /// Catalog contract version.
    #[serde(default)]
    pub version: String,
    /// Every action, in group order.
    #[serde(default)]
    pub actions: Vec<CatalogAction>,
}

/// One field flag supplied on the command line (`--<field>` or `--<field> <value>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldFlag {
    /// Normalized field name (`-` mapped to `_`).
    pub name: String,
    /// Value, absent for a bare boolean flag.
    pub value: Option<String>,
}

/// Parsed tokens after `coding action <id>`.
#[allow(clippy::struct_excessive_bools)] // reason: one boolean per CLI switch (--json/--wait/--confirm/--help).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedActionArgs {
    /// `--input <file|->`.
    pub input: Option<String>,
    /// `--json`.
    pub json: bool,
    /// `--wait`.
    pub wait: bool,
    /// `--confirm`.
    pub confirm: bool,
    /// `--help` / `-h`.
    pub help: bool,
    /// `--url`.
    pub url: Option<String>,
    /// `--tenant`.
    pub tenant: Option<String>,
    /// `--token`.
    pub token: Option<String>,
    /// Dynamic `--<field>` flags in order.
    pub fields: Vec<FieldFlag>,
}

/// Run `coding actions <list|show>`.
pub async fn run_actions(cmd: ActionsCmd) -> u8 {
    match cmd.action {
        ActionsAction::List(list) => run_list(list).await,
        ActionsAction::Show(show) => run_show(show).await,
    }
}

/// Run `coding actions list`.
pub async fn run_list(cmd: ActionsListCmd) -> u8 {
    let ActionsListCmd {
        group,
        target,
        json,
        remote,
    } = cmd;
    match list_actions(group.as_deref(), target.as_deref(), json, &remote).await {
        Ok(()) => EXIT_OK,
        Err(error) => {
            eprintln!("coding actions: {error}");
            error.exit()
        }
    }
}

/// Run `coding actions show <id>`.
pub async fn run_show(cmd: ActionsShowCmd) -> u8 {
    let ActionsShowCmd { id, json, remote } = cmd;
    match show_action(&id, json, &remote).await {
        Ok(()) => EXIT_OK,
        Err(error) => {
            eprintln!("coding actions: {error}");
            error.exit()
        }
    }
}

/// Run `coding action <id> ...`.
pub async fn run_action(cmd: ActionCmd) -> u8 {
    let ActionCmd { id, rest } = cmd;
    match invoke_action(&id, &rest).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("coding action: {error}");
            error.exit()
        }
    }
}

/// One resolved connection to the coding API.
struct Connection {
    base: String,
    tenant: String,
    token: Option<String>,
    client: reqwest::Client,
}

fn connect(remote: &RemoteArgs) -> Result<Connection, ClientError> {
    let base = resolve_url(remote.url.as_deref(), std::env::var("CODING_URL").ok())?;
    let tenant = remote
        .tenant
        .clone()
        .or_else(|| std::env::var("CODING_TENANT").ok())
        .map(|tenant| tenant.trim().to_owned())
        .filter(|tenant| !tenant.is_empty())
        .unwrap_or_else(|| "local".to_owned());
    let token = resolve_action_token(remote.token.as_deref());
    let client = reqwest::Client::builder()
        .timeout(super::REQUEST_TIMEOUT)
        .build()
        .map_err(|err| ClientError::Infra(format!("cannot build an http client: {err}")))?;
    Ok(Connection {
        base,
        tenant,
        token,
        client,
    })
}

fn non_empty_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn env_token(name: &str) -> Option<String> {
    let value = std::env::var(name).ok()?;
    non_empty_trimmed(&value)
}

fn resolve_action_token(flag: Option<&str>) -> Option<String> {
    flag.and_then(non_empty_trimmed)
        .or_else(|| env_token("CODING_TOKEN"))
        .or_else(|| env_token("CODING_GATE_TOKEN"))
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .and_then(|dir| super::git_config(&dir, "coding.token"))
        })
}

async fn fetch_catalog(conn: &Connection) -> Result<Value, ClientError> {
    let response = send_with_retry(RetryPolicy::Reads, || {
        authorize(
            conn.client
                .get(format!("{}/api/actions", conn.base))
                .header("x-tenant-id", &conn.tenant),
            conn.token.as_deref(),
        )
    })
    .await?;
    read_json(response).await
}

fn parse_catalog(raw: &Value) -> Result<CatalogDoc, ClientError> {
    serde_json::from_value(raw.clone())
        .map_err(|err| ClientError::Infra(format!("the catalog response is malformed: {err}")))
}

async fn load_catalog(conn: &Connection) -> Result<CatalogDoc, ClientError> {
    let raw = fetch_catalog(conn).await?;
    parse_catalog(&raw)
}

fn find_action(doc: &CatalogDoc, id: &str) -> Result<CatalogAction, ClientError> {
    doc.actions
        .iter()
        .find(|action| action.id == id)
        .cloned()
        .ok_or_else(|| {
            ClientError::Usage(format!(
                "unknown action id {id:?}; run `coding actions list` to see the catalog"
            ))
        })
}

async fn list_actions(
    group: Option<&str>,
    target: Option<&str>,
    json_output: bool,
    remote: &RemoteArgs,
) -> Result<(), ClientError> {
    let conn = connect(remote)?;
    let doc = load_catalog(&conn).await?;
    let doc = filter_catalog(doc, group, target)?;
    if json_output {
        let value = serde_json::to_value(&doc)
            .map_err(|err| ClientError::Infra(format!("cannot render the catalog: {err}")))?;
        print_json(&value);
    } else {
        println!("{}", render_list_table(&doc.actions));
    }
    Ok(())
}

fn normalize_filter(
    kind: &str,
    value: &str,
    known: &BTreeSet<String>,
) -> Result<String, ClientError> {
    let wanted = value.trim().to_ascii_lowercase();
    if known.contains(&wanted) {
        return Ok(wanted);
    }
    let choices = known.iter().cloned().collect::<Vec<_>>().join(", ");
    Err(ClientError::Usage(format!(
        "unknown {kind} {value:?}; known {kind}s: {choices}"
    )))
}

fn filter_catalog(
    doc: CatalogDoc,
    group: Option<&str>,
    target: Option<&str>,
) -> Result<CatalogDoc, ClientError> {
    let known_groups: BTreeSet<String> = doc
        .actions
        .iter()
        .map(|action| action.group.to_ascii_lowercase())
        .collect();
    let known_targets: BTreeSet<String> = doc
        .actions
        .iter()
        .map(|action| action.target.to_ascii_lowercase())
        .collect();
    let group_filter = group
        .map(|value| normalize_filter("group", value, &known_groups))
        .transpose()?;
    let target_filter = target
        .map(|value| normalize_filter("target", value, &known_targets))
        .transpose()?;
    let actions = doc
        .actions
        .into_iter()
        .filter(|action| {
            group_filter
                .as_deref()
                .is_none_or(|wanted| action.group.eq_ignore_ascii_case(wanted))
                && target_filter
                    .as_deref()
                    .is_none_or(|wanted| action.target.eq_ignore_ascii_case(wanted))
        })
        .collect();
    Ok(CatalogDoc {
        version: doc.version,
        actions,
    })
}

fn render_list_table(actions: &[CatalogAction]) -> String {
    let headers = ["ID", "GROUP", "TARGET", "DESTRUCTIVE", "TITLE"];
    let rows: Vec<Vec<String>> = actions
        .iter()
        .map(|action| {
            vec![
                action.id.clone(),
                action.group.clone(),
                action.target.clone(),
                if action.destructive {
                    "yes".to_owned()
                } else {
                    "no".to_owned()
                },
                action.title.clone(),
            ]
        })
        .collect();
    let columns = headers.len();
    let mut widths = vec![0usize; columns];
    for (index, header) in headers.iter().enumerate() {
        widths[index] = header.chars().count();
    }
    for row in &rows {
        for (index, cell) in row.iter().enumerate().take(columns) {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }
    let header_cells = headers
        .iter()
        .map(|header| (*header).to_owned())
        .collect::<Vec<_>>();
    let mut lines = vec![format_row(&header_cells, &widths)];
    for row in &rows {
        lines.push(format_row(row, &widths));
    }
    lines.join("\n")
}

fn format_row(cells: &[String], widths: &[usize]) -> String {
    let last = cells.len().saturating_sub(1);
    cells
        .iter()
        .enumerate()
        .map(|(index, cell)| {
            let width = widths.get(index).copied().unwrap_or(0);
            if index == last {
                cell.clone()
            } else {
                format!("{cell:<width$}")
            }
        })
        .collect::<Vec<_>>()
        .join("  ")
}

fn render_show(action: &CatalogAction) -> String {
    let mut lines = vec![
        format!("{} — {}", action.id, action.title),
        format!("group: {}", action.group),
        format!("target: {}", action.target),
        format!(
            "destructive: {}",
            if action.destructive { "yes" } else { "no" }
        ),
        format!(
            "endpoint: {} {}",
            action.endpoint.method, action.endpoint.path
        ),
        format!(
            "requires_repo: {}",
            if action.requires_repo { "yes" } else { "no" }
        ),
        format!(
            "requires_source: {}",
            if action.requires_source { "yes" } else { "no" }
        ),
        String::new(),
        action.description.clone(),
        String::new(),
        format!(
            "usage: coding action {} [--input <file|->] [--<field> <value> ...] [--json] [--wait] [--confirm]",
            action.id
        ),
    ];
    if action.target == "job" {
        lines.push(
            "job responses: --wait polls one returned job (top-level id or nested job.id) to its \
             terminal verdict; batch responses ({jobs: [...]}) refuse --wait; degraded results \
             ({state, reason}) print without waiting"
                .to_owned(),
        );
    }
    lines.extend([String::new(), "Fields:".to_owned()]);
    if action.fields.is_empty() {
        lines.push("  (none)".to_owned());
    }
    for field in &action.fields {
        let requirement = if field.required {
            "required"
        } else {
            "optional"
        };
        lines.push(format!(
            "  {} ({}, {requirement})  {}",
            field.name, field.kind, field.title
        ));
        if !field.description.is_empty() {
            lines.push(format!("      {}", field.description));
        }
        if let Some(default) = &field.default {
            lines.push(format!("      default: {}", compact(default)));
        }
        if !field.enum_values.is_empty() {
            lines.push(format!("      values: {}", field.enum_values.join(", ")));
        }
        if let Some(item_kind) = &field.item_kind {
            lines.push(format!("      items: {item_kind}"));
        }
        if let Some(limits) = &field.limits {
            lines.push(format!("      limits: {}", compact(limits)));
        }
    }
    lines.join("\n")
}

fn compact(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| value.to_string())
}

fn print_json(value: &Value) {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    println!("{text}");
}

fn print_action(action: &CatalogAction, json_output: bool) -> Result<(), ClientError> {
    if json_output {
        let value = serde_json::to_value(action)
            .map_err(|err| ClientError::Infra(format!("cannot render the action: {err}")))?;
        print_json(&value);
    } else {
        println!("{}", render_show(action));
    }
    Ok(())
}

async fn show_action(id: &str, json_output: bool, remote: &RemoteArgs) -> Result<(), ClientError> {
    let conn = connect(remote)?;
    let doc = load_catalog(&conn).await?;
    let action = find_action(&doc, id)?;
    print_action(&action, json_output)
}

fn set_switch(slot: &mut bool, inline: Option<&str>, flag: &str) -> Result<(), ClientError> {
    if inline.is_some() {
        return Err(ClientError::Usage(format!("{flag} does not take a value")));
    }
    *slot = true;
    Ok(())
}

fn take_value(
    flag: &str,
    inline: Option<String>,
    rest: &[String],
    index: &mut usize,
) -> Result<String, ClientError> {
    if let Some(value) = inline {
        return Ok(value);
    }
    match rest.get(*index) {
        Some(next) if !next.starts_with("--") => {
            let value = next.clone();
            *index += 1;
            Ok(value)
        }
        _ => Err(ClientError::Usage(format!("{flag} requires a value"))),
    }
}

fn parse_action_args(rest: &[String]) -> Result<ParsedActionArgs, ClientError> {
    let mut parsed = ParsedActionArgs::default();
    let mut index = 0;
    while index < rest.len() {
        let token = &rest[index];
        index += 1;
        if token == "--help" || token == "-h" {
            parsed.help = true;
            continue;
        }
        let Some(body) = token.strip_prefix("--") else {
            return Err(ClientError::Usage(format!(
                "unexpected argument {token:?}; field flags look like --<field> <value>"
            )));
        };
        if body.is_empty() {
            return Err(ClientError::Usage("unexpected argument \"--\"".to_owned()));
        }
        let (raw_name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (body, None),
        };
        let name = raw_name.replace('-', "_");
        if name.is_empty() {
            return Err(ClientError::Usage(format!("invalid flag {token:?}")));
        }
        match name.as_str() {
            "json" => set_switch(&mut parsed.json, inline.as_deref(), "--json")?,
            "wait" => set_switch(&mut parsed.wait, inline.as_deref(), "--wait")?,
            "confirm" => set_switch(&mut parsed.confirm, inline.as_deref(), "--confirm")?,
            "help" => set_switch(&mut parsed.help, inline.as_deref(), "--help")?,
            "input" => {
                let value = take_value("--input", inline, rest, &mut index)?;
                if parsed.input.is_some() {
                    return Err(ClientError::Usage(
                        "--input given more than once".to_owned(),
                    ));
                }
                parsed.input = Some(value);
            }
            "url" => parsed.url = Some(take_value("--url", inline, rest, &mut index)?),
            "tenant" => parsed.tenant = Some(take_value("--tenant", inline, rest, &mut index)?),
            "token" => parsed.token = Some(take_value("--token", inline, rest, &mut index)?),
            other => {
                let value = match inline {
                    Some(value) => Some(value),
                    None => match rest.get(index) {
                        Some(next) if !next.starts_with("--") => {
                            let value = next.clone();
                            index += 1;
                            Some(value)
                        }
                        _ => None,
                    },
                };
                parsed.fields.push(FieldFlag {
                    name: other.to_owned(),
                    value,
                });
            }
        }
    }
    Ok(parsed)
}

fn read_input_map(spec: Option<&str>) -> Result<Map<String, Value>, ClientError> {
    let Some(spec) = spec else {
        return Ok(Map::new());
    };
    let text = if spec == "-" {
        let mut buffer = String::new();
        std::io::stdin()
            .lock()
            .read_to_string(&mut buffer)
            .map_err(|err| ClientError::Usage(format!("cannot read --input from stdin: {err}")))?;
        buffer
    } else {
        std::fs::read_to_string(spec)
            .map_err(|err| ClientError::Usage(format!("cannot read --input {spec}: {err}")))?
    };
    let value: Value = serde_json::from_str(&text)
        .map_err(|err| ClientError::Usage(format!("--input must be a JSON object: {err}")))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(ClientError::Usage(
            "--input must be a JSON object".to_owned(),
        )),
    }
}

fn require_confirmation(action: &CatalogAction, confirm: bool) -> Result<(), ClientError> {
    if action.destructive && !confirm {
        return Err(ClientError::Usage(format!(
            "action {} is destructive; pass --confirm to execute it",
            action.id
        )));
    }
    Ok(())
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn complex_flag_error(field: &CatalogField) -> ClientError {
    ClientError::Usage(format!(
        "field {} has kind {}; pass it with --input <file|-> as JSON",
        field.name, field.kind
    ))
}

fn single_flag<'a>(
    field: &CatalogField,
    flags: &'a [&FieldFlag],
) -> Result<&'a FieldFlag, ClientError> {
    match flags {
        [single] => Ok(single),
        _ => Err(ClientError::Usage(format!(
            "field {} given more than once; use --input for a JSON value",
            field.name
        ))),
    }
}

fn field_value_from_flags(
    field: &CatalogField,
    flags: &[&FieldFlag],
) -> Result<Value, ClientError> {
    match field.kind.as_str() {
        "string" | "text" | "enum" | "path" | "ref" | "repo" | "file" | "symbol" | "snippet" => {
            let flag = single_flag(field, flags)?;
            let raw = flag
                .value
                .as_ref()
                .ok_or_else(|| ClientError::Usage(format!("--{} requires a value", field.name)))?;
            Ok(Value::String(raw.clone()))
        }
        "integer" => {
            let flag = single_flag(field, flags)?;
            let raw = flag
                .value
                .as_ref()
                .ok_or_else(|| ClientError::Usage(format!("--{} requires a value", field.name)))?;
            let number: i64 = raw.trim().parse().map_err(|_| {
                ClientError::Usage(format!("--{} must be an integer, got {raw:?}", field.name))
            })?;
            Ok(Value::from(number))
        }
        "boolean" => {
            let flag = single_flag(field, flags)?;
            let value = match flag.value.as_deref() {
                None => true,
                Some(raw) => parse_bool(raw).ok_or_else(|| {
                    ClientError::Usage(format!(
                        "--{} must be true or false, got {raw:?}",
                        field.name
                    ))
                })?,
            };
            Ok(Value::Bool(value))
        }
        "list" => {
            let item_kind = field.item_kind.as_deref().unwrap_or("string");
            if !matches!(item_kind, "string" | "enum" | "integer") {
                return Err(complex_flag_error(field));
            }
            let mut items = Vec::with_capacity(flags.len());
            for flag in flags {
                let raw = flag.value.as_ref().ok_or_else(|| {
                    ClientError::Usage(format!("--{} requires a value", field.name))
                })?;
                if item_kind == "integer" {
                    let number: i64 = raw.trim().parse().map_err(|_| {
                        ClientError::Usage(format!(
                            "--{} items must be integers, got {raw:?}",
                            field.name
                        ))
                    })?;
                    items.push(Value::from(number));
                } else {
                    items.push(Value::String(raw.clone()));
                }
            }
            Ok(Value::Array(items))
        }
        _ => Err(complex_flag_error(field)),
    }
}

fn map_field_flags(
    action: &CatalogAction,
    input: &mut Map<String, Value>,
    flags: &[FieldFlag],
) -> Result<(), ClientError> {
    let mut grouped: Vec<(&CatalogField, Vec<&FieldFlag>)> = Vec::new();
    for flag in flags {
        let Some(field) = action.fields.iter().find(|field| field.name == flag.name) else {
            let names = action
                .fields
                .iter()
                .map(|field| format!("--{}", field.name))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(ClientError::Usage(format!(
                "unknown field --{} for action {}; known fields: {}",
                flag.name, action.id, names
            )));
        };
        if input.contains_key(&field.name) {
            return Err(ClientError::Usage(format!(
                "field {} given in both --input and --{}",
                field.name, field.name
            )));
        }
        if let Some((_, occurrences)) = grouped
            .iter_mut()
            .find(|(candidate, _)| candidate.name == field.name)
        {
            occurrences.push(flag);
        } else {
            grouped.push((field, vec![flag]));
        }
    }
    for (field, occurrences) in grouped {
        let value = field_value_from_flags(field, &occurrences)?;
        input.insert(field.name.clone(), value);
    }
    Ok(())
}

/// One built HTTP request returned by `POST /api/actions/build`.
#[derive(Debug, Deserialize)]
struct BuiltRequest {
    method: String,
    path: String,
    #[serde(default)]
    body: Value,
}

async fn build_request(
    conn: &Connection,
    action_id: &str,
    fields: &Map<String, Value>,
) -> Result<BuiltRequest, ClientError> {
    let payload = json!({
        "action_id": action_id,
        "fields": Value::Object(fields.clone()),
    });
    let response = send_with_retry(RetryPolicy::Writes, || {
        authorize(
            conn.client
                .post(format!("{}/api/actions/build", conn.base))
                .header("x-tenant-id", &conn.tenant)
                .json(&payload),
            conn.token.as_deref(),
        )
    })
    .await?;
    let value = read_json(response).await.map_err(|error| match error {
        ClientError::Usage(message) => ClientError::Usage(format!("build {action_id}: {message}")),
        ClientError::Infra(message) => ClientError::Infra(format!("build {action_id}: {message}")),
    })?;
    serde_json::from_value(value)
        .map_err(|err| ClientError::Infra(format!("the build response is malformed: {err}")))
}

fn validate_built_path(path: &str) -> Result<(), ClientError> {
    if !path.starts_with("/api/") || path.starts_with("//") {
        return Err(ClientError::Infra(format!(
            "the built request path {path:?} is not a relative /api/ path"
        )));
    }
    Ok(())
}

async fn send_built(conn: &Connection, built: &BuiltRequest) -> Result<Value, ClientError> {
    validate_built_path(&built.path)?;
    let method = reqwest::Method::from_bytes(built.method.as_bytes()).map_err(|err| {
        ClientError::Infra(format!("unsupported HTTP method {:?}: {err}", built.method))
    })?;
    let url = format!("{}{}", conn.base, built.path);
    let policy = if method == reqwest::Method::GET {
        RetryPolicy::Reads
    } else {
        RetryPolicy::Writes
    };
    let response = send_with_retry(policy, || {
        let request = conn
            .client
            .request(method.clone(), &url)
            .header("x-tenant-id", &conn.tenant);
        let request = authorize(request, conn.token.as_deref());
        if method == reqwest::Method::GET || method == reqwest::Method::HEAD {
            request
        } else {
            request.json(&built.body)
        }
    })
    .await?;
    read_json(response).await
}

fn print_job_result(job: &Value) {
    let result = job.get("result").filter(|value| !value.is_null());
    let has_checks = result
        .and_then(|result| result.get("checks"))
        .and_then(Value::as_array)
        .is_some_and(|checks| !checks.is_empty());
    if has_checks {
        super::print_verdict(job);
        return;
    }
    if let Some(result) = result {
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .or_else(|| job.get("status").and_then(Value::as_str))
            .unwrap_or("unknown");
        println!("verdict: {status}");
        if let Some(summary) = result.get("summary").and_then(Value::as_str) {
            println!("summary: {summary}");
        } else {
            print_json(result);
        }
        if let Some(error) = result.get("error").and_then(Value::as_str) {
            println!("error: {error}");
        }
    } else {
        let status = job
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let message = job
            .get("error")
            .and_then(|error| error.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("no result and no message");
        println!("verdict: {status} — {message}");
    }
}

/// Classification of a `target: "job"` action response, mirroring the web console's
/// `classifyJobTargetResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum JobTargetResponse {
    /// One job id, from a top-level `id` or a nested `job.id`.
    Job(String),
    /// A batch response `{jobs: [{id}, ...]}` in request order.
    Jobs(Vec<String>),
    /// An evidence bundle with no job id.
    Bundle { schema: String, bundle: String },
    /// A non-job result carrying a `state` string (degraded/unavailable submission).
    Result,
    /// A response matching none of the recognized job-target shapes.
    Unknown,
}

fn trimmed_value(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).and_then(non_empty_trimmed)
}

fn classify_job_target_response(response: &Value) -> JobTargetResponse {
    let Some(object) = response.as_object() else {
        return JobTargetResponse::Unknown;
    };
    if let Some(id) = trimmed_value(object.get("id")) {
        return JobTargetResponse::Job(id);
    }
    if let Some(job) = object.get("job").and_then(Value::as_object)
        && let Some(id) = trimmed_value(job.get("id"))
    {
        return JobTargetResponse::Job(id);
    }
    if let Some(jobs) = object.get("jobs").and_then(Value::as_array) {
        if jobs.is_empty() {
            return JobTargetResponse::Jobs(Vec::new());
        }
        let mut ids = Vec::with_capacity(jobs.len());
        for job in jobs {
            let id = job.as_object().and_then(|job| trimmed_value(job.get("id")));
            let Some(id) = id else {
                return JobTargetResponse::Unknown;
            };
            ids.push(id);
        }
        return JobTargetResponse::Jobs(ids);
    }
    let schema = trimmed_value(object.get("schema")).unwrap_or_default();
    let bundle = trimmed_value(object.get("bundle")).unwrap_or_default();
    if !bundle.is_empty() || schema.starts_with("coding.evidence/") {
        return JobTargetResponse::Bundle { schema, bundle };
    }
    if object.get("state").and_then(Value::as_str).is_some() {
        return JobTargetResponse::Result;
    }
    JobTargetResponse::Unknown
}

fn created_job_status(created: &Value) -> String {
    created
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| {
            created
                .get("job")
                .and_then(|job| job.get("status"))
                .and_then(Value::as_str)
        })
        .unwrap_or("unknown")
        .to_owned()
}

fn print_batch_jobs(created: &Value) {
    let Some(jobs) = created.get("jobs").and_then(Value::as_array) else {
        return;
    };
    if jobs.is_empty() {
        println!("jobs: none");
        return;
    }
    for job in jobs {
        let id = job.get("id").and_then(Value::as_str).unwrap_or("unknown");
        let status = job
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        println!("job {id} {status}");
    }
}

async fn finish_single_job(
    conn: &Connection,
    created: &Value,
    job_id: &str,
    timeout_seconds: u32,
    wait: bool,
    json_output: bool,
) -> Result<u8, ClientError> {
    if !wait {
        if json_output {
            print_json(created);
        } else {
            println!("job {job_id} {}", created_job_status(created));
        }
        return Ok(EXIT_OK);
    }
    let outcome = super::poll_or_cancel_with(
        &conn.client,
        &conn.base,
        &conn.tenant,
        job_id,
        timeout_seconds,
        conn.token.as_deref(),
        !json_output,
    )
    .await?;
    match outcome {
        super::PollOutcome::Interrupted => Ok(EXIT_INTERRUPTED),
        super::PollOutcome::Verdict(job) => {
            if json_output {
                print_json(&job);
            } else {
                print_job_result(&job);
            }
            Ok(super::verdict_code(&job))
        }
    }
}

async fn finish_job(
    conn: &Connection,
    created: Value,
    timeout_seconds: u32,
    wait: bool,
    json_output: bool,
) -> Result<u8, ClientError> {
    match classify_job_target_response(&created) {
        JobTargetResponse::Job(job_id) => {
            finish_single_job(conn, &created, &job_id, timeout_seconds, wait, json_output).await
        }
        JobTargetResponse::Jobs(ids) => {
            if wait {
                return Err(ClientError::Usage(format!(
                    "--wait is not supported for a batch job response ({} jobs); rerun without \
                     --wait and follow each job id",
                    ids.len()
                )));
            }
            if json_output {
                print_json(&created);
            } else {
                print_batch_jobs(&created);
            }
            Ok(EXIT_OK)
        }
        JobTargetResponse::Bundle { .. } | JobTargetResponse::Result => {
            render_response(&created, json_output);
            Ok(EXIT_OK)
        }
        JobTargetResponse::Unknown => Err(ClientError::Infra(format!(
            "the job response has no recognizable job id or state: {created}"
        ))),
    }
}

fn render_text(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut lines = Vec::with_capacity(map.len());
            for (key, item) in map {
                match item {
                    Value::String(text) if !text.contains('\n') => {
                        lines.push(format!("{key}: {text}"));
                    }
                    Value::Bool(flag) => lines.push(format!("{key}: {flag}")),
                    Value::Number(number) => lines.push(format!("{key}: {number}")),
                    Value::Null => lines.push(format!("{key}: null")),
                    _ => {
                        let nested =
                            serde_json::to_string_pretty(item).unwrap_or_else(|_| item.to_string());
                        lines.push(format!("{key}:\n{nested}"));
                    }
                }
            }
            lines.join("\n")
        }
        _ => serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
    }
}

fn render_response(response: &Value, json_output: bool) {
    if json_output {
        print_json(response);
    } else {
        println!("{}", render_text(response));
    }
}

async fn invoke_action(id: &str, rest: &[String]) -> Result<u8, ClientError> {
    let parsed = parse_action_args(rest)?;
    let remote = RemoteArgs {
        url: parsed.url.clone(),
        tenant: parsed.tenant.clone(),
        token: parsed.token.clone(),
    };
    if parsed.help {
        let conn = connect(&remote)?;
        let doc = load_catalog(&conn).await?;
        let action = find_action(&doc, id)?;
        print_action(&action, parsed.json)?;
        return Ok(EXIT_OK);
    }
    let conn = connect(&remote)?;
    let doc = load_catalog(&conn).await?;
    let action = find_action(&doc, id)?;
    require_confirmation(&action, parsed.confirm)?;
    if parsed.wait && action.target != "job" {
        return Err(ClientError::Usage(format!(
            "--wait only applies to job actions; {} targets {}",
            action.id, action.target
        )));
    }
    let mut fields = read_input_map(parsed.input.as_deref())?;
    map_field_flags(&action, &mut fields, &parsed.fields)?;
    let built = build_request(&conn, &action.id, &fields).await?;
    let timeout_seconds = built
        .body
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .and_then(|seconds| u32::try_from(seconds).ok())
        .unwrap_or(900);
    let response = send_built(&conn, &built).await?;
    if action.target == "job" {
        finish_job(&conn, response, timeout_seconds, parsed.wait, parsed.json).await
    } else {
        render_response(&response, parsed.json);
        Ok(EXIT_OK)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, kind: &str, required: bool) -> CatalogField {
        CatalogField {
            name: name.to_owned(),
            title: name.to_owned(),
            description: format!("{name} description"),
            kind: kind.to_owned(),
            enum_values: Vec::new(),
            required,
            default: None,
            limits: None,
            item_kind: None,
        }
    }

    fn action(
        id: &str,
        target: &str,
        destructive: bool,
        fields: Vec<CatalogField>,
    ) -> CatalogAction {
        CatalogAction {
            id: id.to_owned(),
            group: "execution".to_owned(),
            title: "Title".to_owned(),
            description: "Description".to_owned(),
            target: target.to_owned(),
            binding: json!({}),
            requires_repo: false,
            requires_source: false,
            destructive,
            endpoint: CatalogEndpoint {
                method: "POST".to_owned(),
                path: "/api/jobs".to_owned(),
            },
            fields,
        }
    }

    fn strings(tokens: &[&str]) -> Vec<String> {
        tokens.iter().map(|token| (*token).to_owned()).collect()
    }

    #[test]
    fn action_flags_parse_into_known_switches_and_dynamic_fields() {
        let parsed = parse_action_args(&strings(&[
            "--json",
            "--wait",
            "--confirm",
            "--input",
            "fields.json",
            "--url",
            "http://127.0.0.1:8687",
            "--tenant=t1",
            "--token",
            "tok",
            "--skip-doc-tests",
            "--timeout_seconds=60",
            "--label",
            "one",
        ]))
        .unwrap();
        assert!(parsed.json);
        assert!(parsed.wait);
        assert!(parsed.confirm);
        assert_eq!(parsed.input.as_deref(), Some("fields.json"));
        assert_eq!(parsed.url.as_deref(), Some("http://127.0.0.1:8687"));
        assert_eq!(parsed.tenant.as_deref(), Some("t1"));
        assert_eq!(parsed.token.as_deref(), Some("tok"));
        assert_eq!(
            parsed.fields,
            vec![
                FieldFlag {
                    name: "skip_doc_tests".to_owned(),
                    value: None,
                },
                FieldFlag {
                    name: "timeout_seconds".to_owned(),
                    value: Some("60".to_owned()),
                },
                FieldFlag {
                    name: "label".to_owned(),
                    value: Some("one".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn action_flags_accept_help_stdin_dash_and_reject_malformed_tokens() {
        let parsed = parse_action_args(&strings(&["--help"])).unwrap();
        assert!(parsed.help);
        let parsed = parse_action_args(&strings(&["--input", "-"])).unwrap();
        assert_eq!(parsed.input.as_deref(), Some("-"));
        let parsed = parse_action_args(&strings(&["-h"])).unwrap();
        assert!(parsed.help);

        assert!(matches!(
            parse_action_args(&strings(&["bare"])),
            Err(ClientError::Usage(_))
        ));
        assert!(matches!(
            parse_action_args(&strings(&["--input"])),
            Err(ClientError::Usage(_))
        ));
        assert!(matches!(
            parse_action_args(&strings(&["--input", "a", "--input", "b"])),
            Err(ClientError::Usage(_))
        ));
        assert!(matches!(
            parse_action_args(&strings(&["--json=true"])),
            Err(ClientError::Usage(_))
        ));
        assert!(matches!(
            parse_action_args(&strings(&["--"])),
            Err(ClientError::Usage(_))
        ));
    }

    #[test]
    fn primitive_field_flags_map_to_typed_json_values() {
        let entry = action(
            "job.test",
            "job",
            false,
            vec![
                field("source", "string", true),
                field("timeout_seconds", "integer", false),
                field("skip_doc_tests", "boolean", false),
                field("labels", "list", false),
            ],
        );
        let mut fields = Map::new();
        fields.insert("source".to_owned(), json!("inline"));
        let flags = vec![
            FieldFlag {
                name: "timeout_seconds".to_owned(),
                value: Some("60".to_owned()),
            },
            FieldFlag {
                name: "skip_doc_tests".to_owned(),
                value: None,
            },
            FieldFlag {
                name: "labels".to_owned(),
                value: Some("a".to_owned()),
            },
            FieldFlag {
                name: "labels".to_owned(),
                value: Some("b".to_owned()),
            },
        ];
        map_field_flags(&entry, &mut fields, &flags).unwrap();
        assert_eq!(fields["source"], json!("inline"));
        assert_eq!(fields["timeout_seconds"], json!(60));
        assert_eq!(fields["skip_doc_tests"], json!(true));
        assert_eq!(fields["labels"], json!(["a", "b"]));

        let mut fields = Map::new();
        map_field_flags(
            &entry,
            &mut fields,
            &[FieldFlag {
                name: "skip_doc_tests".to_owned(),
                value: Some("false".to_owned()),
            }],
        )
        .unwrap();
        assert_eq!(fields["skip_doc_tests"], json!(false));
    }

    #[test]
    fn invalid_and_complex_field_flags_are_usage_errors() {
        let entry = action(
            "job.test",
            "job",
            false,
            vec![
                field("timeout_seconds", "integer", false),
                field("skip_doc_tests", "boolean", false),
                field("source", "source", true),
                field("edits", "edits", false),
            ],
        );
        let mut fields = Map::new();
        assert!(matches!(
            map_field_flags(
                &entry,
                &mut fields,
                &[FieldFlag {
                    name: "timeout_seconds".to_owned(),
                    value: Some("soon".to_owned()),
                }]
            ),
            Err(ClientError::Usage(_))
        ));
        assert!(matches!(
            map_field_flags(
                &entry,
                &mut fields,
                &[FieldFlag {
                    name: "skip_doc_tests".to_owned(),
                    value: Some("maybe".to_owned()),
                }]
            ),
            Err(ClientError::Usage(_))
        ));
        let error = map_field_flags(
            &entry,
            &mut fields,
            &[FieldFlag {
                name: "source".to_owned(),
                value: Some("{}".to_owned()),
            }],
        )
        .unwrap_err();
        assert!(error.to_string().contains("--input"), "{error}");
        let error = map_field_flags(
            &entry,
            &mut fields,
            &[FieldFlag {
                name: "edits".to_owned(),
                value: Some("[]".to_owned()),
            }],
        )
        .unwrap_err();
        assert!(error.to_string().contains("--input"), "{error}");
        let error = map_field_flags(
            &entry,
            &mut fields,
            &[FieldFlag {
                name: "bogus".to_owned(),
                value: Some("x".to_owned()),
            }],
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown field"), "{error}");

        let mut fields = Map::new();
        fields.insert("source".to_owned(), json!({"kind": "workspace", "id": "w"}));
        let error = map_field_flags(
            &entry,
            &mut fields,
            &[FieldFlag {
                name: "source".to_owned(),
                value: Some("{}".to_owned()),
            }],
        )
        .unwrap_err();
        assert!(error.to_string().contains("both --input"), "{error}");
    }

    #[test]
    fn destructive_actions_require_an_explicit_confirm() {
        let destructive = action("workspace.delete", "workspace", true, Vec::new());
        let safe = action("workspace.status", "workspace", false, Vec::new());
        let error = require_confirmation(&destructive, false).unwrap_err();
        assert!(matches!(error, ClientError::Usage(_)));
        assert!(error.to_string().contains("--confirm"), "{error}");
        require_confirmation(&destructive, true).unwrap();
        require_confirmation(&safe, false).unwrap();
    }

    #[test]
    fn job_target_responses_classify_like_the_web_console() {
        assert_eq!(
            classify_job_target_response(&json!({"id": "job-1", "status": "queued"})),
            JobTargetResponse::Job("job-1".to_owned())
        );
        assert_eq!(
            classify_job_target_response(&json!({"id": " job-2 "})),
            JobTargetResponse::Job("job-2".to_owned())
        );
        assert_eq!(
            classify_job_target_response(&json!({
                "workspace_id": "ws-1",
                "state": "submitted",
                "job": {"id": "job-9", "status": "queued"}
            })),
            JobTargetResponse::Job("job-9".to_owned())
        );
        assert_eq!(
            classify_job_target_response(&json!({
                "jobs": [{"id": "job-a"}, {"id": "job-b"}]
            })),
            JobTargetResponse::Jobs(vec!["job-a".to_owned(), "job-b".to_owned()])
        );
        assert_eq!(
            classify_job_target_response(&json!({"jobs": []})),
            JobTargetResponse::Jobs(Vec::new())
        );
        assert_eq!(
            classify_job_target_response(&json!({
                "schema": "coding.evidence/1",
                "bundle": "bug_hunt",
                "findings": []
            })),
            JobTargetResponse::Bundle {
                schema: "coding.evidence/1".to_owned(),
                bundle: "bug_hunt".to_owned(),
            }
        );
        assert_eq!(
            classify_job_target_response(&json!({"schema": "coding.evidence/1"})),
            JobTargetResponse::Bundle {
                schema: "coding.evidence/1".to_owned(),
                bundle: String::new(),
            }
        );
        assert_eq!(
            classify_job_target_response(&json!({
                "workspace_id": "ws-1",
                "state": "unavailable",
                "reason": "no manager detected"
            })),
            JobTargetResponse::Result
        );
        assert_eq!(
            classify_job_target_response(&json!({"jobs": [{"id": "job-a"}, {}]})),
            JobTargetResponse::Unknown
        );
        assert_eq!(
            classify_job_target_response(&json!({})),
            JobTargetResponse::Unknown
        );
        assert_eq!(
            classify_job_target_response(&json!(null)),
            JobTargetResponse::Unknown
        );
        assert_eq!(
            classify_job_target_response(&json!({"job": {"status": "queued"}})),
            JobTargetResponse::Unknown
        );
    }

    #[test]
    fn show_help_documents_job_response_and_wait_rules() {
        let entry = action("job.test", "job", false, Vec::new());
        let show = render_show(&entry);
        assert!(show.contains("job responses:"), "{show}");
        assert!(show.contains("--wait polls one returned job"), "{show}");
        assert!(show.contains("batch responses"), "{show}");
        assert!(show.contains("degraded results"), "{show}");
        let workspace = action("workspace.status", "workspace", false, Vec::new());
        assert!(!render_show(&workspace).contains("job responses:"));
    }

    #[test]
    fn catalog_filters_by_group_and_target_and_rejects_unknown_filters() {
        let doc = CatalogDoc {
            version: "1".to_owned(),
            actions: vec![
                action("job.test", "job", false, Vec::new()),
                CatalogAction {
                    group: "workspace".to_owned(),
                    ..action("workspace.status", "workspace", false, Vec::new())
                },
            ],
        };
        let filtered = filter_catalog(doc.clone(), Some("execution"), Some("job")).unwrap();
        assert_eq!(filtered.actions.len(), 1);
        assert_eq!(filtered.actions[0].id, "job.test");
        let filtered = filter_catalog(doc.clone(), Some("workspace"), None).unwrap();
        assert_eq!(filtered.actions.len(), 1);
        assert_eq!(filtered.actions[0].id, "workspace.status");
        assert!(matches!(
            filter_catalog(doc.clone(), Some("nope"), None),
            Err(ClientError::Usage(_))
        ));
        assert!(matches!(
            filter_catalog(doc, None, Some("nope")),
            Err(ClientError::Usage(_))
        ));
    }

    #[test]
    fn list_table_and_show_rendering_include_action_metadata_and_fields() {
        let mut source = field("source", "source", true);
        source.description = "Where the code comes from.".to_owned();
        let mut profile = field("profile", "enum", false);
        profile.enum_values = vec!["rust".to_owned(), "python".to_owned()];
        profile.default = Some(json!("rust"));
        let entry = action("job.test", "job", false, vec![source, profile]);
        let table = render_list_table(std::slice::from_ref(&entry));
        assert!(table.contains("ID"), "{table}");
        assert!(table.contains("DESTRUCTIVE"), "{table}");
        assert!(table.contains("job.test"), "{table}");
        assert!(table.contains("execution"), "{table}");
        assert!(table.contains("job"), "{table}");

        let show = render_show(&entry);
        assert!(show.contains("Description"), "{show}");
        assert!(show.contains("source (source, required)"), "{show}");
        assert!(show.contains("Where the code comes from."), "{show}");
        assert!(show.contains("values: rust, python"), "{show}");
        assert!(show.contains("default: \"rust\""), "{show}");
        assert!(show.contains("destructive: no"), "{show}");
    }

    #[test]
    fn input_json_must_be_an_object_and_merges_without_duplicates() {
        let dir = std::env::temp_dir().join(format!("coding-action-input-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let good = dir.join("good.json");
        std::fs::write(&good, r#"{"source":{"kind":"workspace","id":"w1"}}"#).expect("write");
        let parsed = read_input_map(good.to_str()).unwrap();
        assert_eq!(parsed["source"]["id"], json!("w1"));
        let array = dir.join("array.json");
        std::fs::write(&array, "[1,2]").expect("write");
        assert!(matches!(
            read_input_map(array.to_str()),
            Err(ClientError::Usage(_))
        ));
        assert!(matches!(
            read_input_map(Some("/nonexistent/coding-input.json")),
            Err(ClientError::Usage(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
