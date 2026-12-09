use std::time::Duration;

use eframe::egui::{self, Color32, RichText};

use crate::{
    default_threads, pattern_errors, spawn_search, split_ends, AddressMatch, Placement,
    SearchConfig, SearchPlacement, SearchSession,
};

const DEFAULT_PATH: &str = "vanities.json";

pub fn run() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Algorand Vanity")
            .with_inner_size([1080.0, 720.0])
            .with_min_inner_size([860.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Algorand Vanity",
        options,
        Box::new(|_cc| Ok(Box::new(GuiApp::new()))),
    )
}

struct Stats {
    elapsed: Duration,
    rate: f32,
    total: usize,
    found: usize,
    scheme: String,
    placement: String,
    save_path: String,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            elapsed: Duration::ZERO,
            rate: 0.0,
            total: 0,
            found: 0,
            scheme: "Ed25519".to_string(),
            placement: "Start".to_string(),
            save_path: DEFAULT_PATH.to_string(),
        }
    }
}

struct GuiApp {
    patterns: String,
    match_start: bool,
    match_anywhere: bool,
    match_end: bool,
    threads: usize,
    once: bool,
    falcon: bool,
    save_path: String,
    errors: Vec<String>,
    notice: String,
    session: Option<SearchSession>,
    matches: Vec<AddressMatch>,
    stats: Stats,
}

impl GuiApp {
    fn new() -> Self {
        Self {
            patterns: String::new(),
            match_start: true,
            match_anywhere: false,
            match_end: false,
            threads: default_threads(),
            once: false,
            falcon: false,
            save_path: DEFAULT_PATH.to_string(),
            errors: Vec::new(),
            notice: String::new(),
            session: None,
            matches: Vec::new(),
            stats: Stats::default(),
        }
    }

    fn running(&self) -> bool {
        self.session.is_some()
    }

    fn start(&mut self) {
        self.errors.clear();
        self.notice.clear();
        let vanities: Vec<String> = self
            .patterns
            .split_whitespace()
            .map(|part| part.to_uppercase())
            .filter(|part| !part.is_empty())
            .collect();
        if vanities.is_empty() {
            self.errors.push("Enter at least one pattern.".to_string());
            return;
        }
        for pattern in &vanities {
            self.errors.extend(pattern_errors(pattern));
        }
        if !self.errors.is_empty() {
            return;
        }
        let threads = self.threads.clamp(1, 128);
        self.threads = threads;
        let save_path = if self.save_path.trim().is_empty() {
            DEFAULT_PATH.to_string()
        } else {
            self.save_path.trim().to_string()
        };
        self.save_path = save_path.clone();
        let has_plain = vanities.iter().any(|pattern| split_ends(pattern).is_none());
        let has_ends = vanities.iter().any(|pattern| split_ends(pattern).is_some());
        let mut start = self.match_start;
        let mut anywhere = self.match_anywhere;
        let mut end = self.match_end;
        if has_plain && !(start || anywhere || end) {
            start = true;
            self.match_start = true;
        }
        if !has_plain {
            start = false;
            anywhere = false;
            end = false;
        }
        let placement = SearchPlacement { start, anywhere, end, both_ends: has_ends };
        self.matches.clear();
        self.stats = Stats::default();
        self.session = Some(spawn_search(SearchConfig {
            vanities,
            threads,
            placement,
            save_path,
            once: self.once,
            falcon: self.falcon,
            tui: false,
        }));
    }

    fn stop(&mut self) {
        if let Some(session) = self.session.as_ref() {
            session.stop();
            self.notice = "Stopping…".to_string();
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(session) = self.session.as_ref() else { return };
        if let Ok(state) = session.state.lock() {
            self.stats.elapsed = state.run_time;
            self.stats.rate = state.search_rate;
            self.stats.total = state.total_count;
            self.stats.found = state.match_count;
            self.stats.scheme = state.scheme.clone();
            self.stats.placement = state.placement.to_string();
            self.stats.save_path = state.save_path.clone();
            self.matches = state.matches.clone();
        }
        if session.is_finished() {
            if let Some(mut session) = self.session.take() {
                session.join();
            }
            self.notice = format!("Stopped. {} match(es) saved to {}.", self.stats.found, self.stats.save_path);
        } else {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}

impl Drop for GuiApp {
    fn drop(&mut self) {
        if let Some(session) = self.session.as_mut() {
            session.stop();
            session.join();
        }
    }
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        egui::SidePanel::left("settings")
            .exact_width(360.0)
            .resizable(false)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.heading("Algorand vanity");
                    ui.label("Choose what to look for, then start.");
                    ui.add_space(8.0);
                    self.settings(ui);
                });
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            self.results(ui);
        });
    }
}

impl GuiApp {
    fn settings(&mut self, ui: &mut egui::Ui) {
        let running = self.running();
        ui.add_enabled_ui(!running, |ui| {
            ui.label(RichText::new("Key type").strong());
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.falcon, false, "Ed25519");
                ui.selectable_value(&mut self.falcon, true, "Falcon-1024");
            });
            if self.falcon {
                ui.label(RichText::new("Falcon is much slower. Import the saved mnemonic as a Falcon key, not as a normal account.").small().color(Color32::LIGHT_YELLOW));
            }
            ui.add_space(8.0);
            ui.label(RichText::new("Look for").strong());
            ui.label(RichText::new("One pattern per line, or several separated by spaces. Use PREFIX...SUFFIX when the start and the end must both match.").small());
            ui.add_sized(
                [ui.available_width(), 140.0],
                egui::TextEdit::multiline(&mut self.patterns)
                    .hint_text("ALGO\nALGO...ROCK")
                    .font(egui::TextStyle::Monospace),
            );
            if let Some(note) = effort_note(&self.patterns) {
                ui.label(RichText::new(note).small().color(Color32::LIGHT_YELLOW));
            }
            ui.add_space(8.0);
            ui.label(RichText::new("Where to match plain patterns").strong());
            ui.checkbox(&mut self.match_start, "Start of the address");
            ui.checkbox(&mut self.match_anywhere, "Anywhere");
            ui.checkbox(&mut self.match_end, "End of the address");
            ui.label(RichText::new("PREFIX...SUFFIX always checks both ends, even if these boxes are off.").small());
            ui.add_space(8.0);
            ui.label(RichText::new("Run").strong());
            ui.horizontal(|ui| {
                ui.label("Threads");
                ui.add(egui::DragValue::new(&mut self.threads).range(1..=128).speed(0.2));
            });
            ui.checkbox(&mut self.once, "Stop after each pattern is found once");
            ui.horizontal(|ui| {
                ui.label("Save to");
                ui.add(egui::TextEdit::singleline(&mut self.save_path).desired_width(180.0));
            });
        });
        ui.add_space(10.0);
        if running {
            if ui.add_sized([ui.available_width(), 36.0], egui::Button::new("Stop")).clicked() {
                self.stop();
            }
        } else if ui.add_sized([ui.available_width(), 36.0], egui::Button::new("Start search")).clicked() {
            self.start();
        }
        for error in &self.errors {
            ui.label(RichText::new(error).color(Color32::from_rgb(255, 120, 120)));
        }
    }

    fn results(&mut self, ui: &mut egui::Ui) {
        let scheme = if self.running() || self.stats.total > 0 {
            self.stats.scheme.clone()
        } else if self.falcon {
            "Falcon-1024".to_string()
        } else {
            "Ed25519".to_string()
        };
        ui.label(RichText::new(format!(
            "{}   ·   {:.0} /s   ·   checked {}   ·   found {}   ·   {}",
            format_elapsed(self.stats.elapsed),
            self.stats.rate,
            format_count(self.stats.total),
            self.stats.found,
            scheme,
        )).strong());
        if self.running() || self.stats.total > 0 {
            ui.label(format!("Placement: {}    Saved to {}", self.stats.placement, self.stats.save_path));
        }
        if !self.notice.is_empty() {
            ui.label(RichText::new(&self.notice).color(Color32::LIGHT_GREEN));
        }
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            if self.matches.is_empty() {
                ui.label("Matches show up here.");
                return;
            }
            let matches = self.matches.clone();
            for found in matches.iter().rev().take(100) {
                ui.group(|ui| {
                    paint_address(ui, found);
                    ui.label(format!("Pattern {}", found.target));
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Copy address").clicked() {
                            ui.ctx().copy_text(found.public.clone());
                            self.notice = "Address copied.".to_string();
                        }
                        if ui.button("Copy mnemonic").clicked() {
                            ui.ctx().copy_text(found.mnemonic.clone());
                            self.notice = "Mnemonic copied.".to_string();
                        }
                    });
                    ui.label(RichText::new(&found.mnemonic).monospace().small());
                    if let Some(key) = &found.public_key {
                        if ui.button("Copy Falcon public key").clicked() {
                            ui.ctx().copy_text(key.clone());
                            self.notice = "Public key copied.".to_string();
                        }
                    }
                });
                ui.add_space(4.0);
            }
        });
    }
}

fn paint_address(ui: &mut egui::Ui, found: &AddressMatch) {
    let address = &found.public;
    let green = Color32::from_rgb(90, 210, 130);
    let dim = Color32::from_rgb(150, 150, 150);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let paint = |ui: &mut egui::Ui, text: &str, color: Color32, strong: bool| {
            let mut text = RichText::new(text).monospace().color(color);
            if strong {
                text = text.strong();
            }
            ui.label(text);
        };
        match found.placement {
            Placement::Start => {
                let n = found.target.len().min(address.len());
                paint(ui, &address[..n], green, true);
                paint(ui, &address[n..], dim, false);
            }
            Placement::End => {
                let n = found.target.len().min(address.len());
                paint(ui, &address[..address.len() - n], dim, false);
                paint(ui, &address[address.len() - n..], green, true);
            }
            Placement::Anywhere(index) => {
                let end = (index + found.target.len()).min(address.len());
                let index = index.min(address.len());
                paint(ui, &address[..index], dim, false);
                paint(ui, &address[index..end], green, true);
                paint(ui, &address[end..], dim, false);
            }
            Placement::Ends { prefix, suffix } => {
                let n = address.len();
                let prefix = prefix.min(n);
                let suffix = suffix.min(n);
                if prefix + suffix <= n {
                    paint(ui, &address[..prefix], green, true);
                    paint(ui, &address[prefix..n - suffix], dim, false);
                    paint(ui, &address[n - suffix..], green, true);
                } else {
                    paint(ui, address, green, true);
                }
            }
        }
    });
}

fn effort_note(patterns: &str) -> Option<String> {
    let mut chars = 0usize;
    for pattern in patterns.split_whitespace() {
        let pattern = pattern.to_uppercase();
        let len = if let Some((prefix, suffix)) = split_ends(&pattern) {
            prefix.len() + suffix.len()
        } else {
            pattern.len()
        };
        chars = chars.max(len);
    }
    if chars >= 7 {
        Some(format!("{chars} characters is a long search. 3 on each side is much more realistic than 4."))
    } else if chars >= 5 {
        Some("Five or more characters can take hours, depending on the key type.".to_string())
    } else {
        None
    }
}

fn format_elapsed(duration: Duration) -> String {
    let secs = duration.as_secs();
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
}

fn format_count(count: usize) -> String {
    if count >= 1_000_000_000 {
        format!("{:.2} billion", count as f32 / 1e9)
    } else if count >= 1_000_000 {
        format!("{:.2} million", count as f32 / 1e6)
    } else {
        count.to_string()
    }
}
