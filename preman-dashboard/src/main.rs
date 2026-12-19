// Dashboard lokal untuk premanterminal-v3.2.1.sh
// Hanya mendengarkan 127.0.0.1. Argumen skrip disusun sebagai array (tanpa shell),
// semua input divalidasi, dan satu scan berjalan pada satu waktu.
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    process::Stdio,
    sync::{Arc, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{process::Command, sync::Mutex};

const TOOLS: [&str; 26] = [
    "wafw00f", "whatweb", "whois", "asn", "crtsh", "subfinder", "assetfinder", "amass", "dnsrecon",
    "fierce", "theharvester", "gau", "waybackurls", "internetdb", "shodan", "trufflehog", "hibp",
    "metadata", "httpx", "nmap", "sslscan", "nuclei", "nikto", "wpscan", "wapiti", "zap",
];
const KEYS: [&str; 4] = ["HIBP_API_KEY", "GITHUB_TOKEN", "WPSCAN_API_TOKEN", "SHODAN_API_KEY"];

#[derive(Clone, Serialize, Deserialize)]
struct Job {
    id: String,
    target: String,
    tools: Vec<String>,
    args: Vec<String>,
    started: u64,
    ended: Option<u64>,
    status: String, // running | stopping | done | failed | stopped
    pid: Option<u32>,
    exit: Option<i32>,
}

struct App {
    dir: PathBuf,
    script: PathBuf,
    port: u16,
    jobs: Mutex<HashMap<String, Job>>,
}
type S = Arc<App>;

#[derive(Serialize)]
struct Row {
    idx: u32,
    total: u32,
    title: String,
    level: String,
    secs: u32,
    detail: String,
}

#[derive(Deserialize)]
struct NewJob {
    url: String,
    domain: Option<String>,
    github_org: Option<String>,
    config: Option<String>,
    tools: Vec<String>,
    #[serde(default)]
    expand: bool,
    #[serde(default)]
    no_html: bool,
    #[serde(default)]
    no_pdf: bool,
    #[serde(default)]
    authorized: bool,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn err(c: StatusCode, m: &str) -> Response {
    (c, Json(json!({ "error": m }))).into_response()
}
fn ok_id(id: &str) -> bool {
    !id.is_empty() && id.len() < 40 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}
fn save(a: &App, j: &Job) {
    if let Ok(s) = serde_json::to_string(j) {
        let _ = fs::write(a.dir.join(&j.id).join("meta.json"), s);
    }
}
fn rx(p: &'static str, cell: &'static OnceLock<Regex>) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).unwrap())
}

fn parse(log: &str) -> Vec<Row> {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = rx(
        r"^\s*\S+\s+\[(\d+)/(\d+)\]\s+(.*?)\s+(OK|INFO|LOW|MEDIUM|HIGH|CRITICAL|SKIP|ERROR)\s+\[(\d+):(\d+)\]\s?(.*)$",
        &R,
    );
    log.lines()
        .filter_map(|l| {
            let c = re.captures(l)?;
            let n = |i: usize| c[i].parse::<u32>().unwrap_or(0);
            Some(Row {
                idx: n(1),
                total: n(2),
                title: c[3].trim().to_string(),
                level: c[4].to_string(),
                secs: n(5) * 60 + n(6),
                detail: c[7].trim().to_string(),
            })
        })
        .collect()
}

fn load_settings(a: &App) -> HashMap<String, String> {
    fs::read_to_string(a.dir.join("settings.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn script_out(a: &App, args: &[&str]) -> (bool, String) {
    let o = Command::new("bash")
        .arg(&a.script)
        .args(args)
        .arg("--no-color")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .await;
    match o {
        Ok(o) => (
            o.status.success(),
            format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        ),
        Err(e) => (false, format!("gagal menjalankan skrip: {e}")),
    }
}

// Melindungi dari halaman web lain yang mencoba memanggil API lokal ini.
async fn guard(State(a): State<S>, req: Request<Body>, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let allowed = host == format!("127.0.0.1:{}", a.port) || host == format!("localhost:{}", a.port);
    if !allowed {
        return err(StatusCode::FORBIDDEN, "host tidak diizinkan");
    }
    if req.method() != Method::GET && !req.headers().contains_key("x-preman") {
        return err(StatusCode::FORBIDDEN, "header X-Preman wajib");
    }
    next.run(req).await
}

async fn index() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], include_str!("../assets/index.html"))
}

async fn asset(Path(p): Path<String>) -> Response {
    let (ct, b): (&str, &'static [u8]) = match p.as_str() {
        "app.css" => ("text/css", include_bytes!("../assets/app.css")),
        "chart.js" => ("text/javascript", include_bytes!("../assets/chart.js")),
        "fonts/ibm-plex-sans-latin-400-normal.woff2" => ("font/woff2", include_bytes!("../assets/fonts/ibm-plex-sans-latin-400-normal.woff2")),
        "fonts/ibm-plex-sans-latin-600-normal.woff2" => ("font/woff2", include_bytes!("../assets/fonts/ibm-plex-sans-latin-600-normal.woff2")),
        "fonts/ibm-plex-mono-latin-400-normal.woff2" => ("font/woff2", include_bytes!("../assets/fonts/ibm-plex-mono-latin-400-normal.woff2")),
        "fonts/ibm-plex-mono-latin-500-normal.woff2" => ("font/woff2", include_bytes!("../assets/fonts/ibm-plex-mono-latin-500-normal.woff2")),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, ct)], b).into_response()
}

async fn help(State(a): State<S>) -> String {
    script_out(&a, &["--help"]).await.1
}
async fn list(State(a): State<S>) -> String {
    script_out(&a, &["--list"]).await.1
}

async fn get_settings(State(a): State<S>) -> Json<serde_json::Value> {
    let s = load_settings(&a);
    Json(json!(KEYS.iter().map(|k| (k.to_string(), s.contains_key(*k))).collect::<HashMap<_, _>>()))
}

async fn put_settings(State(a): State<S>, Json(b): Json<HashMap<String, String>>) -> Response {
    let mut s = load_settings(&a);
    for (k, v) in b {
        if !KEYS.contains(&k.as_str()) || v.len() > 300 || v.chars().any(|c| c.is_control()) {
            return err(StatusCode::BAD_REQUEST, "pengaturan tidak valid");
        }
        if v.is_empty() { s.remove(&k); } else { s.insert(k, v); }
    }
    let p = a.dir.join("settings.json");
    let _ = fs::write(&p, serde_json::to_string(&s).unwrap_or_default());
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn init_cfg(State(a): State<S>) -> Json<serde_json::Value> {
    let (ok, out) = script_out(&a, &["--init-config"]).await;
    Json(json!({ "ok": ok, "output": out }))
}

async fn new_job(State(a): State<S>, Json(b): Json<NewJob>) -> Response {
    static U: OnceLock<Regex> = OnceLock::new();
    static D: OnceLock<Regex> = OnceLock::new();
    static O: OnceLock<Regex> = OnceLock::new();
    static C: OnceLock<Regex> = OnceLock::new();
    let bad = |m: &str| err(StatusCode::BAD_REQUEST, m);
    if !b.authorized {
        return bad("konfirmasi dulu bahwa Anda berwenang menguji target ini");
    }
    if !rx(r"^[A-Za-z0-9][A-Za-z0-9.:/_\-\[\]%?=&@+~#,]{2,299}$", &U).is_match(&b.url) {
        return bad("target tidak valid (contoh: https://contoh.com)");
    }
    let mut args: Vec<String> = vec!["-u".into(), b.url.clone(), "--yes".into(), "--no-color".into()];
    if let Some(d) = b.domain.as_deref().filter(|s| !s.is_empty()) {
        if !rx(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$", &D).is_match(d) {
            return bad("domain OSINT tidak valid");
        }
        args.extend(["-d".into(), d.into()]);
    }
    if let Some(o) = b.github_org.as_deref().filter(|s| !s.is_empty()) {
        if !rx(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,99}$", &O).is_match(o) {
            return bad("nama organisasi GitHub tidak valid");
        }
        args.extend(["--github-org".into(), o.into()]);
    }
    if let Some(c) = b.config.as_deref().filter(|s| !s.is_empty()) {
        if !rx(r"^[A-Za-z0-9_./\-]{1,200}$", &C).is_match(c) || c.starts_with('-') {
            return bad("path file konfigurasi tidak valid");
        }
        args.extend(["--config".into(), c.into()]);
    }
    let mut tools: Vec<String> = vec![];
    for t in TOOLS {
        if b.tools.iter().any(|x| x == t) {
            tools.push(t.to_string());
        }
    }
    if tools.is_empty() {
        return bad("pilih minimal satu tool");
    }
    args.extend(tools.iter().map(|t| format!("--{t}")));
    for (on, f) in [(b.expand, "--expand"), (b.no_html, "--no-html"), (b.no_pdf, "--no-pdf")] {
        if on { args.push(f.into()); }
    }

    let mut jobs = a.jobs.lock().await;
    if jobs.values().any(|j| j.status == "running" || j.status == "stopping") {
        return err(StatusCode::CONFLICT, "masih ada scan yang berjalan; tunggu selesai atau hentikan dulu");
    }
    let id = format!("{}-{:x}", now(), SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) & 0xffff);
    let dir = a.dir.join(&id);
    if fs::create_dir_all(&dir).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "gagal membuat folder scan");
    }
    let log = match fs::File::create(dir.join("log.txt")) {
        Ok(f) => f,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "gagal membuat log"),
    };
    let log2 = log.try_clone().unwrap();
    let mut cmd = Command::new("bash");
    cmd.arg(&a.script)
        .args(&args)
        .current_dir(&dir)
        .env("NO_COLOR", "1")
        .envs(load_settings(&a))
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log2))
        .process_group(0);
    // Pastikan SIGINT tidak diabaikan (kalau server dijalankan dengan '&'), supaya tombol "Lewati" bekerja.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("gagal menjalankan skrip: {e}")),
    };
    let job = Job {
        id: id.clone(), target: b.url, tools, args, started: now(), ended: None,
        status: "running".into(), pid: child.id(), exit: None,
    };
    save(&a, &job);
    jobs.insert(id.clone(), job);
    drop(jobs);

    let a2 = a.clone();
    let id2 = id.clone();
    tokio::spawn(async move {
        let code = child.wait().await.ok().and_then(|s| s.code());
        let has_report = fs::read_dir(a2.dir.join(&id2))
            .map(|d| d.flatten().any(|e| e.path().is_dir()))
            .unwrap_or(false);
        let mut m = a2.jobs.lock().await;
        if let Some(j) = m.get_mut(&id2) {
            j.ended = Some(now());
            j.exit = code;
            j.pid = None;
            j.status = if j.status == "stopping" { "stopped" } else if code == Some(0) || has_report { "done" } else { "failed" }.into();
            save(&a2, j);
        }
    });
    Json(json!({ "id": id })).into_response()
}

fn files_of(a: &App, id: &str) -> Vec<serde_json::Value> {
    let root = a.dir.join(id);
    let mut out = vec![];
    for e in fs::read_dir(&root).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            for f in fs::read_dir(&p).into_iter().flatten().flatten() {
                if f.path().is_file() {
                    let rel = format!("{}/{}", e.file_name().to_string_lossy(), f.file_name().to_string_lossy());
                    out.push(json!({ "path": rel, "size": f.metadata().map(|m| m.len()).unwrap_or(0) }));
                }
            }
        }
    }
    out.sort_by(|x, y| x["path"].as_str().cmp(&y["path"].as_str()));
    out
}

async fn job_detail(State(a): State<S>, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let job = match a.jobs.lock().await.get(&id) {
        Some(j) => j.clone(),
        None => return err(StatusCode::NOT_FOUND, "scan tidak ditemukan"),
    };
    let bytes = fs::read(a.dir.join(&id).join("log.txt")).unwrap_or_default();
    let from = q.get("from").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0).min(bytes.len());
    let running = job.status == "running" || job.status == "stopping";
    let mut end = bytes.len();
    if running {
        end = bytes[from..].iter().rposition(|&c| c == b'\n').map(|i| from + i + 1).unwrap_or(from);
    }
    let full = String::from_utf8_lossy(&bytes).to_string();
    Json(json!({
        "job": job, "rows": parse(&full), "files": files_of(&a, &id),
        "log": String::from_utf8_lossy(&bytes[from..end]), "next": end
    }))
    .into_response()
}

async fn jobs(State(a): State<S>) -> Json<serde_json::Value> {
    let mut v: Vec<Job> = a.jobs.lock().await.values().cloned().collect();
    v.sort_by(|x, y| y.started.cmp(&x.started));
    let out: Vec<_> = v
        .into_iter()
        .map(|j| {
            let log = fs::read_to_string(a.dir.join(&j.id).join("log.txt")).unwrap_or_default();
            let mut counts: HashMap<String, u32> = HashMap::new();
            for r in parse(&log) { *counts.entry(r.level).or_default() += 1; }
            json!({ "job": j, "counts": counts })
        })
        .collect();
    Json(json!(out))
}

async fn del_job(State(a): State<S>, Path(id): Path<String>) -> Response {
    if !ok_id(&id) { return err(StatusCode::BAD_REQUEST, "id tidak valid"); }
    let mut m = a.jobs.lock().await;
    match m.get(&id) {
        None => return err(StatusCode::NOT_FOUND, "scan tidak ditemukan"),
        Some(j) if j.status == "running" || j.status == "stopping" => return err(StatusCode::CONFLICT, "scan masih berjalan"),
        _ => {}
    }
    m.remove(&id);
    let _ = fs::remove_dir_all(a.dir.join(&id));
    StatusCode::NO_CONTENT.into_response()
}

async fn signal(a: &S, id: &str, sig: &str, group: bool) -> Response {
    let mut m = a.jobs.lock().await;
    let pid = match m.get_mut(id) {
        Some(j) if j.status == "running" => {
            if group { j.status = "stopping".into(); }
            j.pid
        }
        _ => return err(StatusCode::CONFLICT, "tidak ada scan yang berjalan"),
    };
    drop(m);
    if let Some(p) = pid {
        let t = if group { format!("-{p}") } else { p.to_string() };
        let _ = Command::new("bash").args(["-c", &format!("kill -{sig} -- {t}")]).status().await;
    }
    StatusCode::NO_CONTENT.into_response()
}
// Setara Ctrl+C di terminal: tool yang sedang jalan dilewati, scan lanjut.
async fn skip(State(a): State<S>, Path(id): Path<String>) -> Response {
    signal(&a, &id, "INT", false).await
}
// Setara Ctrl+C dua kali: batalkan seluruh scan.
async fn stop(State(a): State<S>, Path(id): Path<String>) -> Response {
    signal(&a, &id, "TERM", true).await
}

async fn download(State(a): State<S>, Path((id, p)): Path<(String, String)>, Query(q): Query<HashMap<String, String>>) -> Response {
    if !ok_id(&id) || p.split('/').any(|s| s == ".." || s.is_empty()) {
        return err(StatusCode::BAD_REQUEST, "path tidak valid");
    }
    let root = match fs::canonicalize(a.dir.join(&id)) { Ok(r) => r, Err(_) => return err(StatusCode::NOT_FOUND, "tidak ditemukan") };
    let file = match fs::canonicalize(root.join(&p)) {
        Ok(f) if f.starts_with(&root) && f.is_file() => f,
        _ => return err(StatusCode::NOT_FOUND, "file tidak ditemukan"),
    };
    let data = match tokio::fs::read(&file).await { Ok(d) => d, Err(_) => return err(StatusCode::NOT_FOUND, "file tidak terbaca") };
    let name = file.file_name().unwrap().to_string_lossy().replace('"', "");
    let ct = match file.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    };
    let inline = q.contains_key("inline");
    (
        [
            (header::CONTENT_TYPE, ct.to_string()),
            (header::CONTENT_DISPOSITION, format!("{}; filename=\"{}\"", if inline { "inline" } else { "attachment" }, name)),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::CONTENT_SECURITY_POLICY, "sandbox".to_string()),
        ],
        data,
    )
        .into_response()
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PREMAN_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8787);
    let dir = PathBuf::from(std::env::var("PREMAN_DATA").unwrap_or_else(|_| "./data".into()));
    let script = std::env::var("PREMAN_SCRIPT").unwrap_or_else(|_| "./scripts/premanterminal-v3.2.1.sh".into());
    fs::create_dir_all(&dir).expect("tidak bisa membuat folder data");
    let dir = fs::canonicalize(dir).unwrap();
    let script = fs::canonicalize(&script).unwrap_or_else(|_| panic!("skrip tidak ditemukan: {script} (atur PREMAN_SCRIPT)"));

    let mut loaded = HashMap::new();
    for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
        if let Some(mut j) = fs::read_to_string(e.path().join("meta.json")).ok().and_then(|s| serde_json::from_str::<Job>(&s).ok()) {
            if j.status == "running" || j.status == "stopping" { j.status = "failed".into(); j.pid = None; }
            loaded.insert(j.id.clone(), j);
        }
    }
    let st: S = Arc::new(App { dir, script, port, jobs: Mutex::new(loaded) });
    let app = Router::new()
        .route("/", get(index))
        .route("/assets/*p", get(asset))
        .route("/api/help", get(help))
        .route("/api/list", get(list))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/init-config", post(init_cfg))
        .route("/api/jobs", get(jobs).post(new_job))
        .route("/api/jobs/:id", get(job_detail).delete(del_job))
        .route("/api/jobs/:id/skip", post(skip))
        .route("/api/jobs/:id/stop", post(stop))
        .route("/api/jobs/:id/files/*p", get(download))
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        .with_state(st);
    let l = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.expect("port sudah dipakai? atur PREMAN_PORT");
    println!("Premanterminal dashboard: http://127.0.0.1:{port}");
    axum::serve(l, app).await.unwrap();
}
