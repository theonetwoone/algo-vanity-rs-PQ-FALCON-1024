use std::{
    thread,
    fs::File,
    io::{Write, self},
    fmt::Display,
    time::{Instant, Duration},
    sync::{Arc,mpsc,atomic::{AtomicBool, Ordering}, Mutex},
};

use clap::Parser;
use rand::{Rng,thread_rng};
use serde::{Serialize,Deserialize};
use algo_rust_sdk::account::Account;

/// Number of per-thread account checks between notifying main thread
const COUNT_PER_LOOP: usize = 100;

/// Default file path to save vanity addresses to
const DEFAULT_PATH: &str = "vanities.json";

// Maximum number of threads before stopping user
const MAX_THREADS: usize = 128;

// Default number of threads if auto detect fails
const DEFAULT_THREADS: usize = 4;

/// Message types worker threads send back to the main thread loop
enum WorkerMsg {
    AddressMatch(AddressMatch),
    /// (thread id, addresses checked, elapsed)
    Count((usize, usize, Duration))
}

/// Struct for when an address has matched a vanity string.
/// Falcon matches also record the scheme (`f1`), the canonical salt, and the
/// public key. The mnemonic is the 32-byte PQ entropy, not an Ed25519 seed.
#[derive(Serialize,Deserialize,Clone)]
pub struct AddressMatch {
    pub target : String,
    pub public : String,
    pub mnemonic : String,
    pub placement : Placement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme : Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt : Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key : Option<String>,
}

/// Placement of matched string pattern
#[derive(Serialize,Deserialize,Clone)]
pub enum Placement {
    Start,
    Anywhere(usize),
    End,
    /// Prefix and suffix both matched. Lengths are in characters.
    Ends { prefix: usize, suffix: usize },
}

pub struct GlobalState {
    pub vanities: Vec<String>,
    pub threads: usize,
    pub placement: SearchPlacement,
    pub matches: Vec<AddressMatch>,
    pub search_rate: f32,
    pub total_count: usize,
    pub match_count: usize,
    pub start_time: Instant,
    pub run_time: Duration,
    pub save_path: String,
    pub scheme: String,
}

/// Places to search in addresses
#[derive(Clone,Debug)]
pub struct SearchPlacement {
    pub start:bool,
    pub anywhere:bool,
    pub end:bool,
    pub both_ends:bool,
}

impl Display for SearchPlacement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let base = match (self.start,self.anywhere,self.end) {
            (_, true, _) => "Anywhere",
            (true, false, true) => "Start and end",
            (true, false, false) => "Start",
            (false, false, true) => "End",
            (false, false, false) => "Nowhere"
        };
        if self.both_ends && !self.start && !self.anywhere && !self.end {
            write!(f, "Prefix and suffix")
        } else if self.both_ends {
            write!(f, "{base}, plus prefix and suffix")
        } else {
            write!(f, "{base}")
        }
    }
}

// Command line arguments.
#[derive(Parser,Debug)]
struct Cli {
    /// Vanity strings to search for (or a json file path).
    /// PREFIX...SUFFIX requires both ends of the same address, e.g. ALGO...ROCK
    #[clap(num_args = 1..,required = true)]
    vanities: Vec<String>,

    /// Number of threads (auto detects by default)
    #[clap(short, long)]
    threads: Option<usize>,

    /// Look for match at start of address (default)
    #[clap(short, long, default_value_t = false)]
    start: bool,

    /// Look for match anywhere in address
    #[clap(short, long, default_value_t = false)]
    anywhere: bool,

    /// Look for match at end of address
    #[clap(short, long, default_value_t = false)]
    end: bool,

    /// File path for saving vanity addresses
    #[clap(short, long)]
    path: Option<String>,

    /// Exit after finding each vanity pattern once
    #[clap(short, long, default_value_t = false)]
    once: bool,

    /// Search Falcon-1024 post-quantum addresses (Algorand scheme f1) instead of Ed25519.
    /// Each attempt runs Falcon key generation, so this is much slower.
    /// The saved mnemonic is PQ entropy: import it as a Falcon key, not as a normal account.
    #[clap(long, default_value_t = false)]
    falcon: bool,
}

pub fn default_threads() -> usize {
    thread::available_parallelism().map_or(DEFAULT_THREADS, |t| t.get().min(MAX_THREADS))
}

pub struct SearchConfig {
    pub vanities: Vec<String>,
    pub threads: usize,
    pub placement: SearchPlacement,
    pub save_path: String,
    pub once: bool,
    pub falcon: bool,
    pub tui: bool,
}

pub struct SearchSession {
    pub state: Arc<Mutex<GlobalState>>,
    keep_alive: Arc<AtomicBool>,
    joins: Vec<thread::JoinHandle<()>>,
}

impl SearchSession {
    pub fn stop(&self) {
        self.keep_alive.store(false, Ordering::Relaxed);
    }

    pub fn is_finished(&self) -> bool {
        self.joins.iter().all(|handle| handle.is_finished())
    }

    pub fn join(&mut self) {
        for handle in self.joins.drain(..) {
            let _ = handle.join();
        }
    }
}

pub fn spawn_search(cfg: SearchConfig) -> SearchSession {
    let keep_alive = Arc::new(AtomicBool::new(true));
    let state = Arc::new(Mutex::new(GlobalState{
        vanities: cfg.vanities.clone(),
        threads: cfg.threads,
        placement: cfg.placement.clone(),
        matches: Vec::new(),
        search_rate: 0.0f32,
        total_count: 0usize,
        match_count: 0usize,
        start_time: Instant::now(),
        run_time: Duration::ZERO,
        save_path: cfg.save_path.clone(),
        scheme: if cfg.falcon { "Falcon-1024".to_string() } else { "Ed25519".to_string() },
    }));

    let (tx_worker_msg, rx_worker_msg) = mpsc::channel::<WorkerMsg>();
    let (tx_address_match, rx_address_match) = mpsc::channel::<AddressMatch>();

    let mut joins: Vec<_> = (0..cfg.threads).map(|thread_id|{
        let tx_worker_msg_clone = tx_worker_msg.clone();
        let state_clone = state.clone();
        let keep_alive_clone = keep_alive.clone();
        let placement_clone = cfg.placement.clone();
        let falcon = cfg.falcon;
        thread::spawn(move || {
            thread_worker(thread_id, tx_worker_msg_clone, state_clone, keep_alive_clone, placement_clone, falcon);
        })
    }).collect();

    let keep_alive_clone = keep_alive.clone();
    let state_clone = state.clone();
    let once = cfg.once;
    joins.push(thread::spawn(move||{
        thread_main_loop(rx_worker_msg, tx_address_match, state_clone, once, keep_alive_clone);
    }));

    let keep_alive_clone = keep_alive.clone();
    let save_path = cfg.save_path.clone();
    joins.push(thread::spawn(move||{
        if let Err(e) = thread_file_handler(rx_address_match, save_path) {
            keep_alive_clone.store(false, Ordering::Relaxed);
            eprintln!("Error: Unable to save vanity addresses to file: {e}");
        }
    }));

    if cfg.tui {
        let keep_alive_clone = keep_alive.clone();
        let state_clone = state.clone();
        joins.push(thread::spawn(move||{
            thread::sleep(Duration::from_millis(10));
            if let Err(e) = crate::tui::main(&state_clone, keep_alive_clone.clone()) {
                keep_alive_clone.store(false, Ordering::Relaxed);
                eprintln!("Error: Unable to start terminal ui: {e}");
            }
        }));
    }

    drop(tx_worker_msg);
    SearchSession { state, keep_alive, joins }
}

pub fn run_cli() {

    let mut args = Cli::parse();

    // Check for realistic number of threads (fewer than MAX_THREADS)
    let num_threads = match args.threads {
        Some(t @ 1..=MAX_THREADS) => t, // Valid number of threads requested
        Some(0) => { println!("Error: User requested 0 threads, please select 1 or more"); return },
        Some(t) => { println!("Error: User requested {t} threads, please select {MAX_THREADS} or fewer"); return },
        None => default_threads()
    };
    
    // String representing path for saving vanities
    let save_path = args.path.unwrap_or(DEFAULT_PATH.to_string());

    // Attempt to load first argument as json file
    let file_name = args.vanities.first().expect("Clap struct entry 'vanities' is must contain one or more elements.");
    if let Ok(file) = File::open(file_name) {
        args.vanities = if let Ok(vanities_from_file) = serde_json::from_reader::<_,Vec<String>>(&file) { vanities_from_file }
        else { println!("Error: Unable to parse file as valid JSON of correct format, e.g. [\"algo\",\"rand\"]"); return }
    }

    // Ensure all patterns are upper-case
    args.vanities.iter_mut().for_each(|s|{*s = s.to_uppercase()});

    // Ensure all patterns are valid
    let mut invalid_patterns = false;
    for vanity in &args.vanities {
        for error in pattern_errors(vanity) {
            invalid_patterns = true;
            println!("{error}");
        }
    }
    if invalid_patterns { println!("Error: Exiting due to invalid pattern(s)"); return }

    // Plain patterns default to the start of the address. PREFIX...SUFFIX patterns
    // always require both ends, so they do not use that default.
    let has_plain = args.vanities.iter().any(|v| split_ends(v).is_none());
    let has_ends = args.vanities.iter().any(|v| split_ends(v).is_some());
    if has_plain && !(args.start || args.anywhere || args.end) {
        args.start = true;
    }
    if !has_plain {
        args.start = false;
        args.anywhere = false;
        args.end = false;
    }
    let placement = SearchPlacement {
        start: args.start,
        anywhere: args.anywhere,
        end: args.end,
        both_ends: has_ends,
    };

    let mut session = spawn_search(SearchConfig {
        vanities: args.vanities,
        threads: num_threads,
        placement,
        save_path,
        once: args.once,
        falcon: args.falcon,
        tui: true,
    });
    session.join();
    println!("All threads finished, exiting")
}

/// `PREFIX...SUFFIX` means both ends of one address. Anything else is a normal pattern.
pub fn split_ends(pattern: &str) -> Option<(&str, &str)> {
    let (prefix, suffix) = pattern.split_once("...")?;
    if prefix.is_empty() || suffix.is_empty() || suffix.contains("...") {
        None
    } else {
        Some((prefix, suffix))
    }
}

pub fn pattern_errors(pattern: &str) -> Vec<String> {
    let allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if pattern.contains("...") {
        let Some((prefix, suffix)) = split_ends(pattern) else {
            return vec![format!("Pattern {pattern} must look like PREFIX...SUFFIX, with text on both sides")];
        };
        let mut errors = Vec::new();
        for (side, name) in [(prefix, "prefix"), (suffix, "suffix")] {
            for c in side.chars() {
                if !allowed.contains(c) {
                    errors.push(format!("Pattern {pattern} {name} contains '{c}' which can not exist in an Algorand address"));
                }
            }
            if side.len() > 58 {
                errors.push(format!("Pattern {pattern} {name} is longer than an Algorand address"));
            }
        }
        return errors;
    }

    pattern.chars().filter(|c| !allowed.contains(*c)).map(|c| {
        format!("Pattern {pattern} contains '{c}' which can not exist in an Algorand Address")
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_vanity_json_still_loads() {
        let json = r#"[{"target":"ALGO","public":"ALGO","mnemonic":"word","placement":"Start"}]"#;
        let matches: Vec<AddressMatch> = serde_json::from_str(json).unwrap();
        assert_eq!(matches.len(), 1);
        assert!(matches[0].scheme.is_none());
        assert!(matches[0].public_key.is_none());
    }

    #[test]
    fn prefix_and_suffix_require_both_ends() {
        let address = format!("ALGO{}ROCK", "2".repeat(50));
        assert_eq!(address.len(), 58);
        let (prefix, suffix) = split_ends("ALGO...ROCK").unwrap();
        assert!(address.starts_with(prefix) && address.ends_with(suffix));
        assert!(pattern_errors("ALGO...ROCK").is_empty());
        assert!(!address.ends_with("XXXX"));
        assert!(pattern_errors("ALGO...").iter().any(|e| e.contains("both sides")));
        assert!(pattern_errors("...ROCK").iter().any(|e| e.contains("both sides")));
        assert!(pattern_errors("AL...GO...ROCK").iter().any(|e| e.contains("both sides")));
        assert!(pattern_errors("ALG0...ROCK").iter().any(|e| e.contains("prefix")));
    }
}

fn thread_main_loop(
    rx_worker_msg: mpsc::Receiver<WorkerMsg>,
    tx_address_match: mpsc::Sender<AddressMatch>,
    state: Arc<Mutex<GlobalState>>,
    find_only_once: bool,
    keep_alive: Arc<AtomicBool>,
) {

    let mut rates = vec![0.0;state.lock().expect("Unable to lock mutex").threads];
    while let Ok(msg) = rx_worker_msg.recv() {

        let mut state_mut = state.lock().expect("Unable to lock mutex");

        state_mut.run_time = Instant::now().duration_since(state_mut.start_time);

        match msg {

            // Address match has been found
            WorkerMsg::AddressMatch(address_match) => {

                state_mut.matches.push(address_match.clone());

                if find_only_once {
                    if let Some(index) = state_mut.vanities.iter().position(|r| r == &address_match.target)  {
                        state_mut.match_count += 1;
                        _ = tx_address_match.send(address_match);
                        let _removed = state_mut.vanities.remove(index);
                        if state_mut.vanities.is_empty() {
                            println!("Found all vanity addresses!");
                            keep_alive.store(false,Ordering::Relaxed)
                        }
                    }
                } else {
                    state_mut.match_count += 1;
                    _ = tx_address_match.send(address_match);
                }

            },

            // Worker thread counting update
            WorkerMsg::Count((id, checked, duration)) => {
                state_mut.total_count += checked;
                rates[id] = checked as f32 / duration.as_secs_f32();
                state_mut.search_rate = state_mut.search_rate*0.95 + rates.iter().sum::<f32>()*0.05; // LP-filtered rate
            },
        }
    }
}

/// Threads to handle saving matches to json file
fn thread_file_handler(
    rx_address_match: mpsc::Receiver<AddressMatch>,
    path: String
) -> io::Result<()> {

    // Load existing vanity json or create a new one
    let mut matches = if let Ok(file) = File::open(&path) {
        serde_json::from_reader(&file)?
    } else {
        let file = File::create(&path)?;
        serde_json::to_writer(&file, &[0;0])?;
        Vec::new()
    };

    // Receive new address match, add it to vector and save to disk
    while let Ok(message) = rx_address_match.recv() {

        matches.push(message);
        matches.append(& mut rx_address_match.try_iter().collect());

        if let Ok(json_message) = serde_json::to_string_pretty(&matches) {
            let mut file = File::create(&path)?;
            write!(file,"{}", json_message.as_str())?;
        }
    }

    Ok(())
}

fn thread_worker(
    thread_id: usize,
    tx_worker_msg: mpsc::Sender<WorkerMsg>,
    state: Arc<Mutex<GlobalState>>,
    keep_alive: Arc<AtomicBool>,
    placement: SearchPlacement,
    falcon: bool,
) {
    if falcon {
        thread_worker_falcon(thread_id, tx_worker_msg, state, keep_alive, placement);
    } else {
        thread_worker_ed25519(thread_id, tx_worker_msg, state, keep_alive, placement);
    }
}

fn thread_worker_ed25519(
    thread_id: usize,
    tx_worker_msg: mpsc::Sender<WorkerMsg>,
    state: Arc<Mutex<GlobalState>>,
    keep_alive: Arc<AtomicBool>,
    placement: SearchPlacement
) {
    let mut prev_time = Instant::now();
    let mut rng = thread_rng();
    while keep_alive.load(Ordering::Relaxed) {

        // This hack allows for only generating orders of magnitudes fewer random numbers.
        // After generating the first seed, we generate two random numbers which represent
        // two indeces of the seed. These indeces are counted up in the for loops to change
        // the seed ever so slightly. For loops and counting is much faster than generating
        // 32 new random numbers every time. The same perturbed seed is used COUNT_PER_LOOP^2
        // times before a new seed is generated. By default this is 10_000 times.

        let mut seed: [u8; 32] = rng.gen();
        let index0 = rng.gen_range(0..32);
        let index1 = rng.gen_range(0..32);
        if index0 == index1 { continue } // Ensure indeces are different
        let vanity_targets = if let Ok(s) = state.lock() { s.vanities.clone() } else { return };
        let mut acc: Account;
        for _ in 0..COUNT_PER_LOOP {
            seed[index0] = seed[index0].wrapping_add(1);
            for _ in 0..COUNT_PER_LOOP {
                seed[index1] = seed[index1].wrapping_add(1);
                acc = Account::from_seed(seed);
                let address = acc.address().encode_string();
                find_vanity(&tx_worker_msg, &vanity_targets, &address, &placement, |target, found| {
                    AddressMatch {
                        target: target.to_string(),
                        public: address.clone(),
                        mnemonic: acc.mnemonic(),
                        placement: found,
                        scheme: None,
                        salt: None,
                        public_key: None,
                    }
                });
            }
        }

        let current_time = Instant::now();
        let duration = Instant::now().duration_since(prev_time);
        prev_time = current_time;
        _ = tx_worker_msg.send(WorkerMsg::Count((thread_id, COUNT_PER_LOOP * COUNT_PER_LOOP, duration)));
    }
}

/// Falcon-1024 key generation dominates, so each attempt is one fresh entropy seed.
fn thread_worker_falcon(
    thread_id: usize,
    tx_worker_msg: mpsc::Sender<WorkerMsg>,
    state: Arc<Mutex<GlobalState>>,
    keep_alive: Arc<AtomicBool>,
    placement: SearchPlacement,
) {
    const BATCH: usize = 4;
    let mut rng = thread_rng();
    let mut reported_error = false;
    while keep_alive.load(Ordering::Relaxed) {
        let vanity_targets = if let Ok(s) = state.lock() { s.vanities.clone() } else { return };
        let started = Instant::now();
        let mut checked = 0usize;
        for _ in 0..BATCH {
            if !keep_alive.load(Ordering::Relaxed) { break }
            let entropy: [u8; 32] = rng.gen();
            match crate::pq::falcon1024_account(&entropy) {
                Ok(account) => {
                    checked += 1;
                    let address = account.address.clone();
                    find_vanity(&tx_worker_msg, &vanity_targets, &address, &placement, |target, found| {
                        AddressMatch {
                            target: target.to_string(),
                            public: address.clone(),
                            // Same 25-word encoding algokey uses for the PQ entropy.
                            mnemonic: Account::from_seed(entropy).mnemonic(),
                            placement: found,
                            scheme: Some(crate::pq::SCHEME_FALCON1024.to_string()),
                            salt: Some(account.salt),
                            public_key: Some(account.public_key_base64()),
                        }
                    });
                }
                Err(e) => {
                    if !reported_error {
                        eprintln!("Falcon key generation failed: {e}");
                        reported_error = true;
                    }
                }
            }
        }
        if checked > 0 {
            _ = tx_worker_msg.send(WorkerMsg::Count((thread_id, checked, started.elapsed())));
        }
    }
}

fn find_vanity(
    tx_worker_msg: &mpsc::Sender<WorkerMsg>,
    vanity_targets: &[String],
    address: &str,
    placement: &SearchPlacement,
    mut build: impl FnMut(&str, Placement) -> AddressMatch,
) {
    for target in vanity_targets {
        if let Some((prefix, suffix)) = split_ends(target) {
            if address.starts_with(prefix) && address.ends_with(suffix) {
                _ = tx_worker_msg.send(WorkerMsg::AddressMatch(build(target, Placement::Ends {
                    prefix: prefix.len(),
                    suffix: suffix.len(),
                })));
            }
            continue;
        }

        let mut matched_start_end = false;

        // Look for match at start of address
        if placement.start && address.starts_with(target) {
            _ = tx_worker_msg.send(WorkerMsg::AddressMatch(build(target, Placement::Start)));
            matched_start_end = true;
        }

        // Look for match at end of address
        if placement.end && address.ends_with(target) {
            _ = tx_worker_msg.send(WorkerMsg::AddressMatch(build(target, Placement::End)));
            matched_start_end = true;
        }

        // Look for match anywhere in address
        if !matched_start_end && placement.anywhere {
            if let Some(index) = address.find(target) {
                _ = tx_worker_msg.send(
                    WorkerMsg::AddressMatch(build(target, Placement::Anywhere(index)))
                );
            }
        }
    };
}
