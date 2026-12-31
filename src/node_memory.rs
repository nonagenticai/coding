//! The free-memory floor of the node that runs the job Pods.
//!
//! A light Pod starts beside a heavy one, on a node that also has other work. Two limits count:
//! the free memory of the node, and the free part of its `/dev/shm`, because the memory of a kata
//! VM is a file there and that filesystem is full long before the node is.
//!
//! The worker may run on another node, so it cannot read its own `/proc/meminfo`. It asks a
//! Prometheus server for the `node_exporter` metrics of the node instead.

use std::time::Duration;

use serde_json::Value;
use tokio::time::Instant;

/// `CODING_NODE_METRICS_URL`: the base URL of the Prometheus server.
pub const METRICS_URL_ENV: &str = "CODING_NODE_METRICS_URL";
/// `CODING_NODE_METRICS_INSTANCE`: the `instance` label of the node that runs the job Pods.
pub const METRICS_INSTANCE_ENV: &str = "CODING_NODE_METRICS_INSTANCE";
/// `CODING_LIGHT_MIN_FREE_MEMORY_MIB`: no light Pod starts with less available node memory.
pub const MIN_MEMORY_ENV: &str = "CODING_LIGHT_MIN_FREE_MEMORY_MIB";
/// `CODING_LIGHT_MIN_FREE_SHM_MIB`: no light Pod starts with less free `/dev/shm`.
pub const MIN_SHM_ENV: &str = "CODING_LIGHT_MIN_FREE_SHM_MIB";

/// The 2 GiB a light Pod may use, and 2 GiB for everything else on the node.
pub const DEFAULT_MIN_MEMORY_MIB: u64 = 4096;
/// More than the 1.3 GiB that one light VM was measured to use, and less than the 1.9 GiB that one
/// heavy VM was measured to leave: one light Pod fits beside it, a second one does not.
pub const DEFAULT_MIN_SHM_MIB: u64 = 1536;

/// How long a started light Pod may not show in the metrics yet: a scrape interval of 30 s, and
/// the boot of its VM.
const SETTLE: Duration = Duration::from_secs(60);
/// How long one reading is used. The claim loop runs every second.
const READING_TTL: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

/// Where the free memory is read, and below what no light Pod starts.
#[derive(Debug, Clone)]
pub struct MemoryFloor {
    pub url: String,
    pub instance: String,
    pub min_memory_mib: u64,
    pub min_shm_mib: u64,
    /// How long to wait after a light Pod started before another one may start beside it.
    pub settle: Duration,
}

/// One reading of the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeMemory {
    pub available_mib: u64,
    pub free_shm_mib: u64,
}

impl MemoryFloor {
    /// Read the configuration. `None` when the metrics source is not configured, or only half.
    #[must_use]
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let text = |env: &str| {
            get(env)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let mebibytes = |env: &str, default: u64| {
            match text(env) {
            None => default,
            Some(raw) => raw.parse().unwrap_or_else(|_| {
                tracing::warn!(env, value = %raw, default, "not a number of MiB; using the default");
                default
            }),
        }
        };
        match (text(METRICS_URL_ENV), text(METRICS_INSTANCE_ENV)) {
            (Some(url), Some(instance)) => Some(Self {
                url,
                instance,
                min_memory_mib: mebibytes(MIN_MEMORY_ENV, DEFAULT_MIN_MEMORY_MIB),
                min_shm_mib: mebibytes(MIN_SHM_ENV, DEFAULT_MIN_SHM_MIB),
                settle: SETTLE,
            }),
            (None, None) => None,
            _ => {
                tracing::warn!(
                    "{METRICS_URL_ENV} and {METRICS_INSTANCE_ENV} must both be set; the node \
                     memory floor is off"
                );
                None
            }
        }
    }

    fn allows(&self, memory: NodeMemory) -> bool {
        memory.available_mib >= self.min_memory_mib && memory.free_shm_mib >= self.min_shm_mib
    }

    async fn read(&self, client: &reqwest::Client) -> Result<NodeMemory, String> {
        // A JSON string is a valid PromQL string.
        let query = format!(
            "{{__name__=~\"node_memory_(MemAvailable|MemTotal|Shmem)_bytes\",instance={}}}",
            Value::from(self.instance.as_str())
        );
        let mut url =
            reqwest::Url::parse(&format!("{}/api/v1/query", self.url.trim_end_matches('/')))
                .map_err(|error| error.to_string())?;
        url.query_pairs_mut().append_pair("query", &query);
        let body: Value = client
            .get(url)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|error| error.to_string())?
            .json()
            .await
            .map_err(|error| error.to_string())?;
        node_memory(&body)
    }
}

/// Read the answer of the metrics server. Linux caps `/dev/shm` at half of the memory by default,
/// and `Shmem` is everything in it and in every other tmpfs, so the free part is never overstated.
fn node_memory(body: &Value) -> Result<NodeMemory, String> {
    let mebibytes = |name: &str| -> Result<u64, String> {
        let mut series = body["data"]["result"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|series| series["metric"]["__name__"] == name);
        let (Some(only), None) = (series.next(), series.next()) else {
            return Err(format!("not exactly one {name} series for this instance"));
        };
        only["value"][1]
            .as_str()
            .and_then(|bytes| bytes.parse::<u64>().ok())
            .map(|bytes| bytes / (1024 * 1024))
            .ok_or_else(|| format!("{name} is not a number of bytes"))
    };
    let total = mebibytes("node_memory_MemTotal_bytes")?;
    let shmem = mebibytes("node_memory_Shmem_bytes")?;
    Ok(NodeMemory {
        available_mib: mebibytes("node_memory_MemAvailable_bytes")?,
        free_shm_mib: (total / 2).saturating_sub(shmem),
    })
}

/// Decides, for one worker, whether a light Pod may start now.
pub struct MemoryGate {
    floor: Option<MemoryFloor>,
    client: reqwest::Client,
    last: Option<(Instant, bool)>,
    last_start: Option<Instant>,
}

impl MemoryGate {
    #[must_use]
    pub fn new(floor: Option<MemoryFloor>) -> Self {
        Self {
            floor,
            client: reqwest::Client::new(),
            last: None,
            last_start: None,
        }
    }

    /// Record that a light Pod is about to start: the last reading does not include it.
    pub fn started(&mut self) {
        self.last_start = Some(Instant::now());
        self.last = None;
    }

    /// Whether a light Pod may start. `beside_light`: another light job of this worker runs.
    ///
    /// Without a configured floor the answer is always yes. A node that cannot be read is treated
    /// as full: the job waits in the queue, which is recoverable, and the running heavy job lives.
    pub async fn open(&mut self, beside_light: bool) -> bool {
        let Some(floor) = &self.floor else {
            return true;
        };
        if beside_light
            && self
                .last_start
                .is_some_and(|start| start.elapsed() < floor.settle)
        {
            return false;
        }
        if let Some((at, open)) = self.last
            && at.elapsed() < READING_TTL
        {
            return open;
        }
        let was_open = self.last.is_none_or(|(_, open)| open);
        let open = match floor.read(&self.client).await {
            Ok(memory) => {
                let open = floor.allows(memory);
                if open != was_open {
                    tracing::info!(
                        open,
                        available_mib = memory.available_mib,
                        free_shm_mib = memory.free_shm_mib,
                        "node memory: light pods may start only while open"
                    );
                }
                open
            }
            Err(error) => {
                tracing::warn!(%error, "node memory: no reading; light pods wait");
                false
            }
        };
        self.last = Some((Instant::now(), open));
        open
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn answer(values: &[(&str, u64)]) -> Value {
        let result: Vec<Value> = values
            .iter()
            .map(|(name, mib)| {
                json!({
                    "metric": { "__name__": format!("node_memory_{name}_bytes") },
                    "value": [1.0, (mib * 1024 * 1024).to_string()],
                })
            })
            .collect();
        json!({ "status": "success", "data": { "result": result } })
    }

    #[test]
    fn free_shm_is_half_of_the_memory_minus_what_is_in_it() {
        let body = answer(&[
            ("MemTotal", 32_028),
            ("MemAvailable", 8_000),
            ("Shmem", 14_056),
        ]);
        assert_eq!(
            node_memory(&body),
            Ok(NodeMemory {
                available_mib: 8_000,
                free_shm_mib: 1_958,
            })
        );
        assert!(node_memory(&answer(&[("MemTotal", 32_028)])).is_err());
        assert!(node_memory(&json!({ "status": "error" })).is_err());
    }

    #[test]
    fn the_floor_needs_both_the_url_and_the_instance() {
        let floor = |set: &[(&str, &str)]| {
            MemoryFloor::from_env(|env| {
                set.iter()
                    .find(|(name, _)| *name == env)
                    .map(|(_, value)| (*value).to_owned())
            })
        };
        assert!(floor(&[]).is_none());
        assert!(floor(&[(METRICS_URL_ENV, "http://metrics")]).is_none());
        let both = [
            (METRICS_URL_ENV, "http://metrics"),
            (METRICS_INSTANCE_ENV, "node-a"),
            (MIN_SHM_ENV, "many"),
        ];
        let floor = floor(&both).expect("configured");
        assert_eq!(floor.min_memory_mib, DEFAULT_MIN_MEMORY_MIB);
        assert_eq!(floor.min_shm_mib, DEFAULT_MIN_SHM_MIB);
    }
}
