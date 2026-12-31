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
use tokio::sync::watch;
use tokio::task::JoinHandle;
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

/// How long a started light Pod may not show in the metrics yet: the oldest value that is used
/// ([`SAMPLE_WINDOW`] and [`MAX_AGE`]), and the boot of its VM.
const SETTLE: Duration = Duration::from_secs(90);
/// The time between two readings.
const REFRESH: Duration = Duration::from_secs(5);
/// A reading older than this counts as none.
const MAX_AGE: Duration = Duration::from_secs(15);
/// `PromQL`: how old the value behind a reading may be. A plain query would still answer with the
/// last value five minutes after the node stopped reporting.
const SAMPLE_WINDOW: &str = "60s";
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
    /// The time between two readings.
    pub refresh: Duration,
    /// A reading older than this counts as none.
    pub max_age: Duration,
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
                refresh: REFRESH,
                max_age: MAX_AGE,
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
            "{{__name__=~\"node_memory_(MemAvailable|MemTotal|Shmem)_bytes\",instance={}}}[{SAMPLE_WINDOW}]",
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
        only["values"]
            .as_array()
            .and_then(|samples| samples.last())
            .and_then(|sample| sample[1].as_str())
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

/// The latest reading, and when it was asked for.
type Reading = Option<(Instant, NodeMemory)>;

/// Decides, for one worker, whether a light Pod may start now. The node is read in a task of its
/// own, so a slow metrics server never holds up the claim loop.
pub struct MemoryGate {
    floor: MemoryFloor,
    reading: watch::Receiver<Reading>,
    reader: JoinHandle<()>,
    last_start: Option<Instant>,
    was_open: Option<bool>,
}

impl Drop for MemoryGate {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

async fn keep_reading(floor: MemoryFloor, latest: watch::Sender<Reading>) {
    let client = reqwest::Client::new();
    let mut failing = false;
    loop {
        let asked = Instant::now();
        match floor.read(&client).await {
            Ok(memory) => {
                failing = false;
                latest.send_replace(Some((asked, memory)));
            }
            Err(error) => {
                if !failing {
                    tracing::warn!(%error, "node memory: no reading; light pods will wait");
                }
                failing = true;
            }
        }
        tokio::time::sleep(floor.refresh).await;
    }
}

impl MemoryGate {
    /// Start reading the node. Needs a Tokio runtime.
    #[must_use]
    pub fn start(floor: MemoryFloor) -> Self {
        let (latest, reading) = watch::channel(None);
        let reader = tokio::spawn(keep_reading(floor.clone(), latest));
        Self {
            floor,
            reading,
            reader,
            last_start: None,
            was_open: None,
        }
    }

    /// Record that a light Pod is about to start: the metrics do not include it yet.
    pub fn started(&mut self) {
        self.last_start = Some(Instant::now());
    }

    /// Whether a light Pod may start. `beside_light`: another light Pod of this worker runs.
    ///
    /// A node without a recent reading is treated as full: the job waits in the queue, which is
    /// recoverable, and the running heavy job lives.
    pub fn open(&mut self, beside_light: bool) -> bool {
        let reading = *self.reading.borrow();
        let fresh = reading
            .filter(|(asked, _)| asked.elapsed() <= self.floor.max_age)
            .map(|(_, memory)| memory);
        let open = fresh.is_some_and(|memory| self.floor.allows(memory));
        if self.was_open.replace(open) != Some(open) {
            tracing::info!(
                open,
                reading = ?fresh,
                "node memory: light pods may start only while open"
            );
        }
        let settling = beside_light
            && self
                .last_start
                .is_some_and(|start| start.elapsed() < self.floor.settle);
        open && !settling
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
                    "values": [[1.0, "0"], [2.0, (mib * 1024 * 1024).to_string()]],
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
