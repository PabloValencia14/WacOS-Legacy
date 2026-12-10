//! Leitor local do estado do T3 Code (`%USERPROFILE%\.t3\userdata\statev2.sqlite` e `server-runtime.json`).
//! Carrega `winsqlite3.dll` dinamicamente (sem novas dependências no Cargo), confere se o servidor está vivo,
//! vigia alterações na pasta via `ReadDirectoryChangesW` (com debounce de ~200 ms e fallback de 3 s ativo / 15 s ocioso)
//! e publica snapshots e eventos incrementais para a Ilha Dinâmica (`ShellIlha`).
#![allow(dead_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{c_void, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Mutex, OnceLock};

use comum::windows::core::*;
use comum::windows::Win32::Foundation::*;
use comum::windows::Win32::Networking::WinHttp::*;
use comum::windows::Win32::Storage::FileSystem::*;
use comum::windows::Win32::System::IO::{CancelIo, GetOverlappedResult, OVERLAPPED};
use comum::windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use comum::windows::Win32::System::Threading::{
    CreateEventW, GetExitCodeProcess, OpenProcess, ResetEvent, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};
use comum::windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetAncestor, GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW, SetForegroundWindow,
    ShowWindowAsync, GA_ROOT, SW_RESTORE,
};
use comum::{pc, wz};

use crate::{apps, log, shell};

const SQLITE_OK: i32 = 0;
const SQLITE_ROW: i32 = 100;
const SQLITE_DONE: i32 = 101;
const SQLITE_OPEN_READONLY: i32 = 0x0000_0001;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityEntry {
    pub kind: String,
    pub verb: String,
    pub detail: String,
    pub running: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    pub status: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveThread {
    pub thread_id: String,
    pub title: String,
    pub project_name: String,
    pub provider: String,
    pub run_status: String,
    pub started_hhmm: String,
    pub elapsed: String,
    pub branch: String,
    pub activity: String,
    pub last_action: String,
    pub activity_feed: Vec<ActivityEntry>,
    pub plan_done: usize,
    pub plan_total: usize,
    pub current_step: String,
    pub plan_steps: Vec<PlanStep>,
    pub subagent_count: usize,
    pub pending_requests: usize,
    pub pending_kind: String,
    pub model: String,
    pub is_delegated: bool,
    pub is_recent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    Completed,
    Failed,
    Approval,
    UserInput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct T3Notice {
    pub kind: NoticeKind,
    pub title: String,
    pub sub: String,
    pub thread_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptOption {
    pub label: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPrompt {
    pub request_id: String,
    pub thread_id: String,
    /// Root thread used only for display; prompts still reply to `thread_id`.
    pub root_thread_id: String,
    pub kind: String,
    pub header: String,
    pub question: String,
    pub question_id: String,
    pub options: Vec<PromptOption>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub server_alive: bool,
    pub active_runs: usize,
    pub running_subagents: usize,
    pub pending_requests: usize,
    /// Root conversation selected for the compact notch strip.
    pub active_root_thread_id: String,
    pub threads: Vec<ActiveThread>,
    pub pending_prompts: Vec<PendingPrompt>,
}

struct Shared {
    snapshot: Snapshot,
    notices: VecDeque<T3Notice>,
}

static STATE: OnceLock<Mutex<Shared>> = OnceLock::new();
static STARTED: AtomicBool = AtomicBool::new(false);
static TARGET_WND: AtomicIsize = AtomicIsize::new(0);
static TARGET_MSG: AtomicIsize = AtomicIsize::new(0);

fn shared() -> &'static Mutex<Shared> {
    STATE.get_or_init(|| {
        Mutex::new(Shared {
            snapshot: Snapshot::default(),
            notices: VecDeque::new(),
        })
    })
}

pub fn snapshot() -> Snapshot {
    shared().lock().unwrap().snapshot.clone()
}

pub fn pop_notice() -> Option<T3Notice> {
    shared().lock().unwrap().notices.pop_front()
}

pub fn start(hwnd: HWND, wm_msg: u32) {
    TARGET_WND.store(hwnd.0 as isize, Ordering::Relaxed);
    TARGET_MSG.store(wm_msg as isize, Ordering::Relaxed);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::Builder::new()
        .name("t3code-watch".into())
        .spawn(watcher_loop)
        .ok();
}

fn post_update() {
    let h = TARGET_WND.load(Ordering::Relaxed);
    let m = TARGET_MSG.load(Ordering::Relaxed) as u32;
    if h != 0 && m != 0 {
        unsafe {
            let _ = PostMessageW(HWND(h as *mut c_void), m, WPARAM(0), LPARAM(0));
        }
    }
}

// ================= winsqlite3.dll dinâmica

type FnOpenV2 = unsafe extern "C" fn(*const u8, *mut *mut c_void, i32, *const u8) -> i32;
type FnCloseV2 = unsafe extern "C" fn(*mut c_void) -> i32;
type FnBusyTimeout = unsafe extern "C" fn(*mut c_void, i32) -> i32;
type FnPrepareV2 = unsafe extern "C" fn(*mut c_void, *const u8, i32, *mut *mut c_void, *mut *const u8) -> i32;
type FnStep = unsafe extern "C" fn(*mut c_void) -> i32;
type FnReset = unsafe extern "C" fn(*mut c_void) -> i32;
type FnFinalize = unsafe extern "C" fn(*mut c_void) -> i32;
type FnBindInt64 = unsafe extern "C" fn(*mut c_void, i32, i64) -> i32;
type FnBindText = unsafe extern "C" fn(*mut c_void, i32, *const u8, i32, isize) -> i32;
type FnColText = unsafe extern "C" fn(*mut c_void, i32) -> *const u8;
type FnColBytes = unsafe extern "C" fn(*mut c_void, i32) -> i32;
type FnColInt64 = unsafe extern "C" fn(*mut c_void, i32) -> i64;

struct SqliteApi {
    _lib: usize,
    open_v2: FnOpenV2,
    close_v2: FnCloseV2,
    busy_timeout: FnBusyTimeout,
    prepare_v2: FnPrepareV2,
    step: FnStep,
    reset: FnReset,
    finalize: FnFinalize,
    bind_int64: FnBindInt64,
    bind_text: FnBindText,
    col_text: FnColText,
    col_bytes: FnColBytes,
    col_int64: FnColInt64,
}

static SQLITE: OnceLock<Option<SqliteApi>> = OnceLock::new();

fn sqlite_api() -> Option<&'static SqliteApi> {
    SQLITE
        .get_or_init(|| unsafe {
            let lib = LoadLibraryW(w!("winsqlite3.dll"))
                .or_else(|_| LoadLibraryW(w!("C:\\Windows\\System32\\winsqlite3.dll")))
                .ok()?;
            let open_v2: FnOpenV2 = std::mem::transmute(GetProcAddress(lib, s!("sqlite3_open_v2"))?);
            let close_v2: FnCloseV2 = std::mem::transmute(
                GetProcAddress(lib, s!("sqlite3_close_v2"))
                    .or_else(|| GetProcAddress(lib, s!("sqlite3_close")))?,
            );
            let busy_timeout: FnBusyTimeout =
                std::mem::transmute(GetProcAddress(lib, s!("sqlite3_busy_timeout"))?);
            let prepare_v2: FnPrepareV2 =
                std::mem::transmute(GetProcAddress(lib, s!("sqlite3_prepare_v2"))?);
            let step: FnStep = std::mem::transmute(GetProcAddress(lib, s!("sqlite3_step"))?);
            let reset: FnReset = std::mem::transmute(GetProcAddress(lib, s!("sqlite3_reset"))?);
            let finalize: FnFinalize =
                std::mem::transmute(GetProcAddress(lib, s!("sqlite3_finalize"))?);
            let bind_int64: FnBindInt64 =
                std::mem::transmute(GetProcAddress(lib, s!("sqlite3_bind_int64"))?);
            let bind_text: FnBindText =
                std::mem::transmute(GetProcAddress(lib, s!("sqlite3_bind_text"))?);
            let col_text: FnColText =
                std::mem::transmute(GetProcAddress(lib, s!("sqlite3_column_text"))?);
            let col_bytes: FnColBytes =
                std::mem::transmute(GetProcAddress(lib, s!("sqlite3_column_bytes"))?);
            let col_int64: FnColInt64 =
                std::mem::transmute(GetProcAddress(lib, s!("sqlite3_column_int64"))?);
            Some(SqliteApi {
                _lib: lib.0 as usize,
                open_v2,
                close_v2,
                busy_timeout,
                prepare_v2,
                step,
                reset,
                finalize,
                bind_int64,
                bind_text,
                col_text,
                col_bytes,
                col_int64,
            })
        })
        .as_ref()
}

struct Db<'a> {
    api: &'a SqliteApi,
    raw: *mut c_void,
}

impl<'a> Db<'a> {
    fn open_ro(api: &'a SqliteApi, path: &Path) -> Option<Self> {
        let s = path.to_str()?;
        let c = CString::new(s).ok()?;
        let mut raw = std::ptr::null_mut();
        let rc = unsafe { (api.open_v2)(c.as_ptr() as *const u8, &mut raw, SQLITE_OPEN_READONLY, std::ptr::null()) };
        if rc != SQLITE_OK || raw.is_null() {
            if !raw.is_null() {
                unsafe { (api.close_v2)(raw) };
            }
            return None;
        }
        unsafe {
            (api.busy_timeout)(raw, 200);
        }
        Some(Db { api, raw })
    }

    fn prepare(&self, sql: &str) -> Option<Stmt<'a>> {
        let mut raw = std::ptr::null_mut();
        let bytes = sql.as_bytes();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.raw,
                bytes.as_ptr(),
                bytes.len() as i32,
                &mut raw,
                std::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || raw.is_null() {
            return None;
        }
        Some(Stmt { api: self.api, raw })
    }
}

impl Drop for Db<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                (self.api.close_v2)(self.raw);
            }
        }
    }
}

struct Stmt<'a> {
    api: &'a SqliteApi,
    raw: *mut c_void,
}

impl Stmt<'_> {
    fn bind_i64(&self, idx: i32, v: i64) -> bool {
        unsafe { (self.api.bind_int64)(self.raw, idx, v) == SQLITE_OK }
    }

    fn bind_str(&self, idx: i32, v: &str) -> bool {
        unsafe { (self.api.bind_text)(self.raw, idx, v.as_ptr(), v.len() as i32, -1) == SQLITE_OK }
    }

    fn step_row(&self) -> bool {
        unsafe { (self.api.step)(self.raw) == SQLITE_ROW }
    }

    fn reset(&self) {
        unsafe { (self.api.reset)(self.raw) };
    }

    fn col_i64(&self, col: i32) -> i64 {
        unsafe { (self.api.col_int64)(self.raw, col) }
    }

    fn col_str(&self, col: i32) -> String {
        unsafe {
            let p = (self.api.col_text)(self.raw, col);
            let n = (self.api.col_bytes)(self.raw, col);
            if p.is_null() || n <= 0 {
                return String::new();
            }
            let slice = std::slice::from_raw_parts(p, n as usize);
            String::from_utf8_lossy(slice).into_owned()
        }
    }
}

impl Drop for Stmt<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                (self.api.finalize)(self.raw);
            }
        }
    }
}

// ================= JSON mínimo para server-runtime.json e payload_json

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn parse_json_str(b: &[u8], i: &mut usize) -> Option<String> {
    skip_ws(b, i);
    if *b.get(*i)? != b'"' {
        return None;
    }
    *i += 1;
    let mut out = Vec::new();
    while *i < b.len() {
        let c = b[*i];
        if c == b'"' {
            *i += 1;
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
        if c == b'\\' {
            *i += 1;
            let esc = *b.get(*i)?;
            match esc {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'"' | b'\\' | b'/' => out.push(esc),
                b'u' => {
                    let h = std::str::from_utf8(b.get(*i + 1..*i + 5)?).ok()?;
                    let mut cp = u32::from_str_radix(h, 16).ok()?;
                    *i += 4;
                    if (0xD800..0xDC00).contains(&cp)
                        && b.get(*i + 1) == Some(&b'\\')
                        && b.get(*i + 2) == Some(&b'u')
                    {
                        if let Some(lo) = b
                            .get(*i + 3..*i + 7)
                            .and_then(|s| std::str::from_utf8(s).ok())
                            .and_then(|s| u32::from_str_radix(s, 16).ok())
                        {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo.wrapping_sub(0xDC00) & 0x3FF);
                            *i += 6;
                        }
                    }
                    let mut tmp = [0u8; 4];
                    out.extend_from_slice(
                        char::from_u32(cp)
                            .unwrap_or('?')
                            .encode_utf8(&mut tmp)
                            .as_bytes(),
                    );
                }
                x => out.push(x),
            }
            *i += 1;
        } else {
            out.push(c);
            *i += 1;
        }
    }
    None
}

fn skip_json_val(b: &[u8], i: &mut usize) -> Option<()> {
    skip_ws(b, i);
    match *b.get(*i)? {
        b'"' => {
            parse_json_str(b, i)?;
        }
        b'{' => {
            *i += 1;
            skip_ws(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return Some(());
            }
            loop {
                parse_json_str(b, i)?;
                skip_ws(b, i);
                if *b.get(*i)? != b':' {
                    return None;
                }
                *i += 1;
                skip_json_val(b, i)?;
                skip_ws(b, i);
                match *b.get(*i)? {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        break;
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *i += 1;
            skip_ws(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return Some(());
            }
            loop {
                skip_json_val(b, i)?;
                skip_ws(b, i);
                match *b.get(*i)? {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        break;
                    }
                    _ => return None,
                }
            }
        }
        _ => {
            while *i < b.len() && !matches!(b[*i], b',' | b'}' | b']') && !b[*i].is_ascii_whitespace() {
                *i += 1;
            }
        }
    }
    Some(())
}

/// Extrai campos escalares de primeiro nível (ou aninhado `modelSelection.model`) de um objeto JSON.
fn json_object_field(json: &str, target_key: &str) -> Option<String> {
    let b = json.as_bytes();
    let mut i = 0;
    skip_ws(b, &mut i);
    if *b.get(i)? != b'{' {
        return None;
    }
    i += 1;
    loop {
        skip_ws(b, &mut i);
        if *b.get(i)? == b'}' {
            return None;
        }
        let k = parse_json_str(b, &mut i)?;
        skip_ws(b, &mut i);
        if *b.get(i)? != b':' {
            return None;
        }
        i += 1;
        skip_ws(b, &mut i);
        if k == target_key {
            if b.get(i) == Some(&b'"') {
                return parse_json_str(b, &mut i);
            }
            let ini = i;
            skip_json_val(b, &mut i)?;
            return Some(json[ini..i].trim().to_string());
        }
        skip_json_val(b, &mut i)?;
        skip_ws(b, &mut i);
        match *b.get(i)? {
            b',' => i += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

fn json_object_raw_field<'a>(json: &'a str, target_key: &str) -> Option<&'a str> {
    let b = json.as_bytes();
    let mut i = 0;
    skip_ws(b, &mut i);
    if *b.get(i)? != b'{' {
        return None;
    }
    i += 1;
    loop {
        skip_ws(b, &mut i);
        if *b.get(i)? == b'}' {
            return None;
        }
        let key = parse_json_str(b, &mut i)?;
        skip_ws(b, &mut i);
        if *b.get(i)? != b':' {
            return None;
        }
        i += 1;
        skip_ws(b, &mut i);
        if key == target_key {
            let start = i;
            skip_json_val(b, &mut i)?;
            return Some(json[start..i].trim());
        }
        skip_json_val(b, &mut i)?;
        skip_ws(b, &mut i);
        match *b.get(i)? {
            b',' => i += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

fn json_model_from_run(payload: &str) -> String {
    if let Some(ms) = json_object_field(payload, "modelSelection") {
        if let Some(m) = json_object_field(&ms, "model") {
            return m;
        }
    }
    String::new()
}

fn thread_root_id_from_payload(thread_id: &str, payload: &str) -> (String, bool) {
    let lineage = json_object_field(payload, "lineage").unwrap_or_default();
    let is_subagent = json_object_field(&lineage, "relationshipToParent").as_deref() == Some("subagent");
    if !is_subagent {
        return (thread_id.to_string(), false);
    }
    let root = json_object_field(&lineage, "rootThreadId")
        .filter(|root| !root.trim().is_empty() && root.trim() != "null")
        .or_else(|| json_object_field(&lineage, "parentThreadId").filter(|root| !root.trim().is_empty() && root.trim() != "null"))
        .unwrap_or_default();
    (root, true)
}

fn subagent_parent(db: &Db<'_>, thread_id: &str) -> Option<String> {
    db.prepare(
        "SELECT thread_id FROM orchestration_v2_projection_subagents \
         WHERE child_thread_id = ?1 OR provider_thread_id = ?1 \
         ORDER BY updated_at DESC LIMIT 1",
    ).and_then(|st| {
        let _ = st.bind_str(1, thread_id);
        if st.step_row() { Some(st.col_str(0)) } else { None }
    }).filter(|parent| !parent.is_empty() && parent != thread_id)
}

fn thread_payload(db: &Db<'_>, thread_id: &str) -> Option<String> {
    db.prepare(
        "SELECT COALESCE(payload_json, '') FROM orchestration_v2_projection_threads \
         WHERE thread_id = ?1 LIMIT 1",
    ).and_then(|st| {
        let _ = st.bind_str(1, thread_id);
        if st.step_row() { Some(st.col_str(0)) } else { None }
    })
}

fn resolve_thread_root(db: &Db<'_>, thread_id: &str, payload: &str) -> (String, bool) {
    let (_, payload_marks_subagent) = thread_root_id_from_payload(thread_id, payload);
    let has_subagent_relation = subagent_parent(db, thread_id).is_some();
    let is_subagent = payload_marks_subagent
        || thread_id.starts_with("thread:delegated-task:")
        || has_subagent_relation;
    if !is_subagent {
        return (thread_id.to_string(), false);
    }

    let mut current = thread_id.to_string();
    let mut current_payload = payload.to_string();
    let mut current_payload_known = !payload.trim().is_empty();
    let mut visited = HashSet::new();
    for _ in 0..16 {
        if !visited.insert(current.clone()) {
            break;
        }
        let (candidate, payload_marks_subagent) = thread_root_id_from_payload(&current, &current_payload);
        let parent = subagent_parent(db, &current);
        let current_is_subagent = payload_marks_subagent
            || current.starts_with("thread:delegated-task:")
            || parent.is_some();
        if !current_is_subagent && current != thread_id && current_payload_known {
            return (current, true);
        }

        if payload_marks_subagent && !candidate.is_empty() && candidate != current {
            current = candidate;
        } else if let Some(parent) = parent {
            current = parent;
        } else {
            break;
        }
        let Some(next_payload) = thread_payload(db, &current) else {
            current_payload.clear();
            current_payload_known = false;
            continue;
        };
        current_payload = next_payload;
        current_payload_known = true;
    }
    (String::new(), true)
}

fn thread_metadata(db: &Db<'_>, thread_id: &str) -> (String, String) {
    db.prepare(
        "SELECT COALESCE(t.title, ''), COALESCE(p.title, '') \
         FROM orchestration_v2_projection_threads t \
         LEFT JOIN projection_projects p ON p.project_id = t.project_id \
         WHERE t.thread_id = ?1 LIMIT 1",
    ).and_then(|st| {
        let _ = st.bind_str(1, thread_id);
        if st.step_row() { Some((st.col_str(0), st.col_str(1))) } else { None }
    }).unwrap_or_default()
}

// ================= caminhos e vida do servidor T3 Code

fn userdata_dir() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .or_else(|| {
            let d = std::env::var_os("HOMEDRIVE")?;
            let p = std::env::var_os("HOMEPATH")?;
            let mut pb = PathBuf::from(d);
            pb.push(p);
            Some(pb)
        })?;
    Some(home.join(".t3").join("userdata"))
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        let Ok(hp) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut code = 0u32;
        let ok = GetExitCodeProcess(hp, &mut code).is_ok() && code == STILL_ACTIVE.0 as u32;
        let _ = CloseHandle(hp);
        ok
    }
}

fn server_runtime_pid(dir: &Path) -> Option<u32> {
    let txt = std::fs::read_to_string(dir.join("server-runtime.json")).ok()?;
    json_object_field(&txt, "pid")?.parse::<u32>().ok()
}

fn check_server_alive(dir: &Path) -> bool {
    match server_runtime_pid(dir) {
        Some(pid) => is_pid_alive(pid),
        None => false,
    }
}

// ================= leitura do SQLite e eventos incrementais

struct PollState {
    last_seq: i64,
    seen_notices: VecDeque<String>,
    seen_set: HashSet<String>,
}

impl PollState {
    fn new() -> Self {
        Self {
            last_seq: -1,
            seen_notices: VecDeque::new(),
            seen_set: HashSet::new(),
        }
    }

    fn mark_notice(&mut self, key: String) -> bool {
        if self.seen_set.contains(&key) {
            return false;
        }
        if self.seen_notices.len() >= 128 {
            if let Some(old) = self.seen_notices.pop_front() {
                self.seen_set.remove(&old);
            }
        }
        self.seen_set.insert(key.clone());
        self.seen_notices.push_back(key);
        true
    }
}

fn format_thread_sub(project: &str, title: &str) -> String {
    match (project.trim().is_empty(), title.trim().is_empty()) {
        (false, false) => format!("{} · {}", project.trim(), title.trim()),
        (true, false) => title.trim().to_string(),
        (false, true) => project.trim().to_string(),
        (true, true) => "T3 Code".to_string(),
    }
}

fn poll_once(dir: &Path, ps: &mut PollState) -> (Snapshot, Vec<T3Notice>) {
    let server_alive = check_server_alive(dir);
    let db_path = dir.join("statev2.sqlite");
    if !server_alive || !db_path.exists() {
        return (
            Snapshot {
                server_alive,
                ..Default::default()
            },
            Vec::new(),
        );
    }
    let Some(api) = sqlite_api() else {
        return (
            Snapshot {
                server_alive,
                ..Default::default()
            },
            Vec::new(),
        );
    };
    let Some(db) = Db::open_ro(api, &db_path) else {
        return (
            Snapshot {
                server_alive,
                ..Default::default()
            },
            Vec::new(),
        );
    };

fn parse_iso_utc_epoch_secs(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    let hh: i64 = s.get(11..13)?.parse().ok()?;
    let mm: i64 = s.get(14..16)?.parse().ok()?;
    let ss: i64 = s.get(17..19)?.parse().ok()?;
    let (y_adj, m_adj) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let doy = (153 * m_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hh * 3600 + mm * 60 + ss)
}

fn elapsed_since_iso(iso: &str) -> String {
    let Some(start) = parse_iso_utc_epoch_secs(iso) else {
        return String::new();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let secs = (now - start).max(0);
    format!("{}:{:02}", secs / 60, secs % 60)
}

fn parse_plan_summary(payload: &str) -> (usize, usize, String, Vec<PlanStep>) {
    let Some(raw_steps) = json_object_raw_field(payload, "steps") else {
        return (0, 0, String::new(), Vec::new());
    };
    let bytes = raw_steps.as_bytes();
    let mut i = 0usize;
    skip_ws(bytes, &mut i);
    if bytes.get(i) != Some(&b'[') {
        return (0, 0, String::new(), Vec::new());
    }
    i += 1;

    let mut done = 0usize;
    let mut total = 0usize;
    let mut current = String::new();
    let mut steps = Vec::new();
    loop {
        skip_ws(bytes, &mut i);
        match bytes.get(i) {
            Some(&b']') | None => break,
            Some(&b',') => {
                i += 1;
                continue;
            }
            _ => {}
        }
        let start = i;
        if skip_json_val(bytes, &mut i).is_none() {
            break;
        }
        let Some(item) = raw_steps.get(start..i) else { break };
        let Some(status) = json_object_field(item, "status") else { continue };
        let status = match status.as_str() {
            "completed" => "completed",
            "running" | "in_progress" => "in_progress",
            "pending" => "pending",
            _ => continue,
        };
        total += 1;
        if status == "completed" {
            done += 1;
        }
        let text = json_object_field(item, "text")
            .or_else(|| json_object_field(item, "step"))
            .or_else(|| json_object_field(item, "title"))
            .unwrap_or_default();
        if current.is_empty() && status == "in_progress" {
            current = text.clone();
        }
        if !text.trim().is_empty() {
            steps.push(PlanStep { status: status.to_string(), text });
        }
    }
    (done, total, current, steps)
}

fn unwrap_shell_command(raw: &str) -> String {
    let mut s = raw.trim();
    for prefix in [
        "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\"",
        "\"C:\\\\Program Files\\\\PowerShell\\\\7\\\\pwsh.exe\"",
        "pwsh.exe",
        "pwsh",
        "powershell.exe",
        "powershell",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
            break;
        }
    }
    for flag in ["-NoProfile", "-NonInteractive", "-Command", "-c"] {
        if let Some(rest) = s.strip_prefix(flag) {
            s = rest.trim();
        }
    }
    s.trim_matches(|c| c == '"' || c == '\'').lines().next().unwrap_or("").trim().to_string()
}

fn turn_item_entry(kind: &str, status: &str, payload: &str) -> ActivityEntry {
    let running = status == "running" || status == "in_progress" || status == "started";
    let title = json_object_field(payload, "title").unwrap_or_default();
    let (akind, verb, detail) = match kind {
        "command_execution" => {
            let cmd = json_object_field(payload, "input")
                .or_else(|| json_object_field(payload, "command"))
                .map(|c| unwrap_shell_command(&c))
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| title.clone());
            ("command", if running { "Running" } else { "Ran command" }.to_string(), cmd)
        }
        "file_change" => {
            let path = json_object_field(payload, "fileName")
                .or_else(|| json_object_field(payload, "path"))
                .or_else(|| json_object_field(payload, "filePath"))
                .unwrap_or_else(|| title.clone());
            let short = path.rsplit(['\\', '/']).take(2).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("/");
            ("fileChange", if running { "Editing" } else { "Edited" }.to_string(), short)
        }
        "file_search" => {
            let pat = json_object_field(payload, "pattern").unwrap_or_else(|| title.clone());
            ("search", "Searched".to_string(), pat)
        }
        "web_search" => {
            let pat = json_object_field(payload, "query").unwrap_or_else(|| title.clone());
            ("search", "Searched".to_string(), pat)
        }
        "dynamic_tool" | "mcp_tool_call" => {
            let name = json_object_field(payload, "toolName")
                .or_else(|| json_object_field(payload, "name"))
                .unwrap_or_else(|| "tool".into());
            let arg = json_object_field(payload, "viewedImagePath")
                .or_else(|| json_object_field(payload, "path"))
                .or_else(|| json_object_field(payload, "query"))
                .or_else(|| json_object_field(payload, "input"))
                .unwrap_or_else(|| title.clone());
            let short_arg = if arg.contains('\\') || arg.contains('/') {
                arg.rsplit(['\\', '/']).take(2).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("/")
            } else {
                arg
            };
            if name.contains("read") || name.contains("search") || name.contains("grep") {
                ("search", "Searched".to_string(), if short_arg.is_empty() { name } else { short_arg })
            } else if name.contains("image") {
                ("image", "Viewed".to_string(), if short_arg.is_empty() { name } else { short_arg })
            } else {
                ("tool", if running { "Running" } else { "Called" }.to_string(), if short_arg.is_empty() { name } else { format!("{name}: {short_arg}") })
            }
        }
        "approval_request" => ("other", "Approval".to_string(), json_object_field(payload, "prompt").unwrap_or(title)),
        "user_input_request" => ("other", "Question".to_string(), title),
        _ => ("other", kind.replace('_', " "), title),
    };
    ActivityEntry {
        kind: akind.to_string(),
        verb,
        detail,
        running,
    }
}

fn format_turn_item_action(kind: &str, status: &str, payload: &str) -> String {
    let e = turn_item_entry(kind, status, payload);
    if e.detail.is_empty() {
        e.verb
    } else {
        format!("{} {}", e.verb, e.detail)
    }
}

    let mut threads_map: HashMap<String, ActiveThread> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let ensure_thread = |map: &mut HashMap<String, ActiveThread>,
                         ord: &mut Vec<String>,
                         tid: &str,
                         title: &str,
                         project: &str| {
        if !map.contains_key(tid) {
            if tid.starts_with("thread:delegated-task:") {
                return;
            }
            ord.push(tid.to_string());
            map.insert(
                tid.to_string(),
                ActiveThread {
                    thread_id: tid.to_string(),
                    title: if title.is_empty() { "T3 Code".to_string() } else { title.to_string() },
                    project_name: project.to_string(),
                    provider: String::new(),
                    run_status: String::new(),
                    started_hhmm: String::new(),
                    elapsed: String::new(),
                    branch: String::new(),
                    activity: String::new(),
                    last_action: String::new(),
                    activity_feed: Vec::new(),
                    plan_done: 0,
                    plan_total: 0,
                    current_step: String::new(),
                    plan_steps: Vec::new(),
                    subagent_count: 0,
                    pending_requests: 0,
                    pending_kind: String::new(),
                    model: String::new(),
                    is_delegated: tid.starts_with("thread:delegated-task:"),
                    is_recent: false,
                },
            );
        } else if let Some(t) = map.get_mut(tid) {
            if t.title == "T3 Code" && !title.is_empty() {
                t.title = title.to_string();
            }
            if t.project_name.is_empty() && !project.is_empty() {
                t.project_name = project.to_string();
            }
        }
    };

    // 1. Execuções ativas
    let mut active_runs = 0usize;
    let mut active_root_thread_id = String::new();
    let mut fallback_root_thread_id = String::new();
    let mut active_run_ids: HashMap<String, String> = HashMap::new();
    if let Some(st) = db.prepare(
        "SELECT r.thread_id, r.status, COALESCE(t.title, ''), COALESCE(p.title, ''), r.payload_json, \
                COALESCE(r.provider, ''), COALESCE(r.requested_at, ''), r.run_id, COALESCE(p.workspace_root, ''), COALESCE(t.payload_json, '') \
         FROM orchestration_v2_projection_runs r \
         LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = r.thread_id \
         LEFT JOIN projection_projects p ON p.project_id = t.project_id \
         WHERE r.status IN ('queued', 'preparing', 'starting', 'running', 'waiting') \
           AND t.deleted_at IS NULL \
           AND r.thread_id NOT LIKE 'thread:delegated-task:%' \
         ORDER BY r.requested_at DESC",
    ) {
        while st.step_row() {
            let tid = st.col_str(0);
            let status = st.col_str(1);
            let title = st.col_str(2);
            let project = st.col_str(3);
            let payload = st.col_str(4);
            let provider = st.col_str(5);
            let req_at = st.col_str(6);
            let run_id = st.col_str(7);
            let ws_root = st.col_str(8);
            let thread_payload = st.col_str(9);
            if tid.is_empty() {
                continue;
            }
            active_runs += 1;
            active_run_ids.entry(tid.clone()).or_insert(run_id);
            let (display_tid, is_subagent) = resolve_thread_root(&db, &tid, &thread_payload);
            if display_tid.is_empty() {
                continue;
            }
            let (display_title, display_project) = if is_subagent {
                thread_metadata(&db, &display_tid)
            } else {
                (title, project)
            };
            if active_root_thread_id.is_empty() && !is_subagent {
                active_root_thread_id = display_tid.clone();
            } else if fallback_root_thread_id.is_empty() && is_subagent {
                fallback_root_thread_id = display_tid.clone();
            }
            ensure_thread(&mut threads_map, &mut order, &display_tid, &display_title, &display_project);
            if let Some(t) = threads_map.get_mut(&display_tid) {
                if is_subagent {
                    continue;
                }
                if t.run_status.is_empty() {
                    t.run_status = status;
                }
                if t.provider.is_empty() && !provider.is_empty() {
                    t.provider = provider;
                }
                if t.elapsed.is_empty() && !req_at.is_empty() {
                    t.elapsed = elapsed_since_iso(&req_at);
                    if req_at.len() >= 16 {
                        t.started_hhmm = req_at[11..16].to_string();
                    }
                }
                if t.branch.is_empty() {
                    t.branch = json_object_field(&payload, "branch").unwrap_or_else(|| {
                        ws_root.rsplit(['\\', '/']).next().unwrap_or("").to_string()
                    });
                }
                if t.model.is_empty() {
                    t.model = json_model_from_run(&payload);
                }
            }
        }
    }

    // 2. Subagentes em execução
    let mut running_subagents = 0usize;
    if let Some(st) = db.prepare(
        "SELECT s.thread_id, COALESCE(t.title, ''), COALESCE(p.title, ''), COALESCE(t.payload_json, '') \
         FROM orchestration_v2_projection_subagents s \
         LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = s.thread_id \
         LEFT JOIN projection_projects p ON p.project_id = t.project_id \
         WHERE s.status = 'running' AND t.deleted_at IS NULL \
         ORDER BY s.updated_at DESC",
    ) {
        while st.step_row() {
            let tid = st.col_str(0);
            let title = st.col_str(1);
            let project = st.col_str(2);
            let thread_payload = st.col_str(3);
            if tid.is_empty() {
                continue;
            }
            let (display_tid, is_subagent) = resolve_thread_root(&db, &tid, &thread_payload);
            if display_tid.is_empty() {
                running_subagents += 1;
                continue;
            }
            let (display_title, display_project) = if is_subagent { thread_metadata(&db, &display_tid) } else { (title, project) };
            if active_root_thread_id.is_empty() && fallback_root_thread_id.is_empty() {
                fallback_root_thread_id = display_tid.clone();
            }
            running_subagents += 1;
            ensure_thread(&mut threads_map, &mut order, &display_tid, &display_title, &display_project);
            if let Some(t) = threads_map.get_mut(&display_tid) {
                t.subagent_count += 1;
            }
        }
    }

fn parse_prompt_from_request(request_id: &str, thread_id: &str, root_thread_id: &str, kind: &str, q_payload: &str, ti_payload: &str) -> PendingPrompt {
    let payload = if !ti_payload.is_empty() { ti_payload } else { q_payload };
    let is_input = kind.contains("input") || payload.contains("\"questions\"") || q_payload.contains("\"questions\"");
    if !is_input {
        let req_kind = json_object_field(q_payload, "requestKind")
            .or_else(|| json_object_field(ti_payload, "requestKind"))
            .unwrap_or_else(|| kind.to_string());
        let detail = json_object_field(ti_payload, "prompt")
            .or_else(|| json_object_field(ti_payload, "command"))
            .or_else(|| json_object_field(ti_payload, "input"))
            .or_else(|| json_object_field(ti_payload, "detail"))
            .or_else(|| json_object_field(ti_payload, "title"))
            .or_else(|| json_object_field(q_payload, "prompt"))
            .or_else(|| json_object_field(q_payload, "command"))
            .or_else(|| json_object_field(q_payload, "input"))
            .or_else(|| json_object_field(q_payload, "detail"))
            .or_else(|| json_object_field(q_payload, "title"))
            .unwrap_or_default();
        return PendingPrompt {
            request_id: request_id.to_string(),
            thread_id: thread_id.to_string(),
            root_thread_id: root_thread_id.to_string(),
            kind: "approval".into(),
            header: format!("Approval · {req_kind}"),
            question: detail,
            question_id: String::new(),
            options: Vec::new(),
        };
    }
    let src = if ti_payload.contains("\"questions\"") { ti_payload } else { q_payload };
    let q_slice = src
        .find("\"questions\"")
        .and_then(|i| src[i..].find('{').map(|j| &src[i + j..]))
        .unwrap_or(src);
    let qid = json_object_field(q_slice, "id").unwrap_or_else(|| "q1".into());
    let header = json_object_field(q_slice, "header").unwrap_or_else(|| "Question".into());
    let question = json_object_field(q_slice, "question")
        .or_else(|| json_object_field(src, "prompt"))
        .or_else(|| json_object_field(q_payload, "prompt"))
        .unwrap_or_else(|| header.clone());
    let mut options = Vec::new();
    if let Some(opts_raw) = json_object_field(q_slice, "options") {
        let ob = opts_raw.as_bytes();
        let mut oi = 0usize;
        skip_ws(ob, &mut oi);
        if ob.get(oi) == Some(&b'[') {
            oi += 1;
            while oi < ob.len() && options.len() < 5 {
                skip_ws(ob, &mut oi);
                if matches!(ob.get(oi), None | Some(b']')) {
                    break;
                }
                if ob.get(oi) == Some(&b',') {
                    oi += 1;
                    continue;
                }
                if ob.get(oi) == Some(&b'{') {
                    let obj_str = &opts_raw[oi..];
                    let label = json_object_field(obj_str, "label").unwrap_or_default();
                    let mut desc = json_object_field(obj_str, "description").unwrap_or_default();
                    if desc == label {
                        desc.clear();
                    }
                    if !label.is_empty() {
                        options.push(PromptOption { label, description: desc });
                    }
                    if skip_json_val(ob, &mut oi).is_none() {
                        break;
                    }
                } else if skip_json_val(ob, &mut oi).is_none() {
                    break;
                }
            }
        }
    }
    PendingPrompt {
        request_id: request_id.to_string(),
        thread_id: thread_id.to_string(),
        root_thread_id: root_thread_id.to_string(),
        kind: "userInput".into(),
        header,
        question,
        question_id: qid,
        options,
    }
}

    // 3. Aprovações / perguntas pendentes
    let mut pending_requests = 0usize;
    let mut pending_prompts: Vec<PendingPrompt> = Vec::new();
    if let Some(st) = db.prepare(
        "SELECT q.thread_id, q.kind, COALESCE(t.title, ''), COALESCE(p.title, ''), q.runtime_request_id, COALESCE(q.payload_json, ''), COALESCE(ti.payload_json, ''), COALESCE(t.payload_json, '') \
         FROM orchestration_v2_projection_runtime_requests q \
         LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = q.thread_id \
         LEFT JOIN projection_projects p ON p.project_id = t.project_id \
         LEFT JOIN orchestration_v2_projection_turn_items ti ON ti.node_id = q.node_id \
         WHERE q.status = 'pending' AND t.deleted_at IS NULL \
         ORDER BY q.created_at DESC",
    ) {
        while st.step_row() {
            let tid = st.col_str(0);
            let kind = st.col_str(1);
            let title = st.col_str(2);
            let project = st.col_str(3);
            let req_id = st.col_str(4);
            let q_payload = st.col_str(5);
            let ti_payload = st.col_str(6);
            let thread_payload = st.col_str(7);
            if tid.is_empty() {
                continue;
            }
            let (display_tid, is_subagent) = resolve_thread_root(&db, &tid, &thread_payload);
            let (display_title, display_project) = if display_tid.is_empty() {
                (String::new(), String::new())
            } else if is_subagent {
                thread_metadata(&db, &display_tid)
            } else {
                (title, project)
            };
            if !display_tid.is_empty() && active_root_thread_id.is_empty() && fallback_root_thread_id.is_empty() {
                fallback_root_thread_id = display_tid.clone();
            }
            pending_requests += 1;
            if !req_id.is_empty() {
                pending_prompts.push(parse_prompt_from_request(&req_id, &tid, &display_tid, &kind, &q_payload, &ti_payload));
            }
            if !display_tid.is_empty() {
                ensure_thread(&mut threads_map, &mut order, &display_tid, &display_title, &display_project);
            }
            if let Some(t) = threads_map.get_mut(&display_tid) {
                t.pending_requests += 1;
                if t.pending_kind.is_empty() {
                    t.pending_kind = kind;
                }
            }
        }
    }

    if active_root_thread_id.is_empty() {
        active_root_thread_id = fallback_root_thread_id;
    }

    if let Some(st) = db.prepare(
        "SELECT provider FROM orchestration_v2_projection_runs \
         WHERE thread_id = ?1 AND TRIM(provider) <> '' \
         ORDER BY requested_at DESC, run_id DESC LIMIT 1",
    ) {
        for thread in threads_map.values_mut().filter(|thread| thread.provider.is_empty()) {
            if st.bind_str(1, &thread.thread_id) && st.step_row() {
                thread.provider = st.col_str(0);
            }
            st.reset();
        }
    }

    // 3b. Paso/herramienta viva por hilo (nodos activos)
    if let Some(st) = db.prepare(
        "SELECT thread_id, kind, status \
         FROM orchestration_v2_projection_nodes \
         WHERE status IN ('pending', 'starting', 'running', 'waiting') \
         ORDER BY started_at DESC",
    ) {
        while st.step_row() {
            let tid = st.col_str(0);
            let kind = st.col_str(1);
            if let Some(t) = threads_map.get_mut(&tid) {
                if t.activity.is_empty() {
                    t.activity = match kind.as_str() {
                        "approval_request" => "Waiting for approval".into(),
                        "user_input_request" => "Waiting for input".into(),
                        "tool_call" => "Running tool…".into(),
                        "subagent" => "Running subagent…".into(),
                        "root_turn" => "Thinking…".into(),
                        _ => String::new(),
                    };
                }
            }
        }
    }

    // 3c. Enriquecer solo los hilos activos con plan en curso y última acción (estilo T3Notch)
    for tid in &order {
        if let Some(t) = threads_map.get_mut(tid) {
            if let Some(st) = db.prepare(
                "SELECT COALESCE(payload_json, '') FROM orchestration_v2_projection_plans \
                 WHERE thread_id = ?1 AND kind = 'todo_list' ORDER BY rowid DESC LIMIT 1",
            ) {
                let _ = st.bind_str(1, tid);
                if st.step_row() {
                    let (done, total, cur, steps) = parse_plan_summary(&st.col_str(0));
                    t.plan_done = done;
                    t.plan_total = total;
                    t.current_step = cur;
                    t.plan_steps = steps;
                }
            }
            if let Some(st) = db.prepare(
                "SELECT COALESCE(type, ''), COALESCE(status, ''), COALESCE(payload_json, '') \
                 FROM orchestration_v2_projection_turn_items \
                 WHERE thread_id = ?1 \
                   AND type IN ('command_execution', 'file_change', 'dynamic_tool', 'file_search', 'web_search', 'mcp_tool_call', 'approval_request', 'user_input_request') \
                 ORDER BY ordinal DESC LIMIT 4",
            ) {
                let _ = st.bind_str(1, tid);
                let mut feed = Vec::new();
                while st.step_row() {
                    let k = st.col_str(0);
                    let s_ = st.col_str(1);
                    let p = st.col_str(2);
                    if t.last_action.is_empty() {
                        t.last_action = format_turn_item_action(&k, &s_, &p);
                    }
                    feed.push(turn_item_entry(&k, &s_, &p));
                }
                feed.reverse();
                t.activity_feed = feed;
            }
        }
    }
    let _ = active_run_ids;

    let mut threads: Vec<ActiveThread> = order
        .into_iter()
        .filter_map(|id| threads_map.remove(&id))
        .collect();
    threads.sort_by_key(|t| {
        (
            if t.pending_requests > 0 { 0 } else { 1 },
            if t.is_delegated { 1 } else { 0 },
            std::cmp::Reverse(t.subagent_count),
        )
    });

    // 4. Eventos incrementais v2 (notificações de conclusão, falha ou aprovação/entrada)
    let mut notices = Vec::new();
    let max_seq = db
        .prepare("SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2")
        .and_then(|st| if st.step_row() { Some(st.col_i64(0)) } else { None })
        .unwrap_or(0);

    if ps.last_seq < 0 {
        // Primeira leitura: posiciona no último evento sem disparar histórico antigo
        ps.last_seq = max_seq;
    } else if max_seq > ps.last_seq {
        if let Some(st) = db.prepare(
            "SELECT e.sequence, e.event_type, e.stream_id, e.payload_json, \
                    COALESCE(t.title, ''), COALESCE(p.title, '') \
             FROM orchestration_events e \
             LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = e.stream_id \
             LEFT JOIN projection_projects p ON p.project_id = t.project_id \
             WHERE e.sequence > ?1 AND e.sequence <= ?2 \
               AND e.application_event_version = 2 \
               AND e.event_type IN ('run.updated', 'runtime-request.updated') \
             ORDER BY e.sequence ASC",
        ) {
            let _ = st.bind_i64(1, ps.last_seq);
            let _ = st.bind_i64(2, max_seq);
            while st.step_row() {
                let et = st.col_str(1);
                let tid = st.col_str(2);
                let payload = st.col_str(3);
                let title = st.col_str(4);
                let project = st.col_str(5);
                let sub = format_thread_sub(&project, &title);
                let obj_id = json_object_field(&payload, "id").unwrap_or_else(|| tid.clone());
                let status = json_object_field(&payload, "status").unwrap_or_default();

                if et == "run.updated" {
                    // Evita inundar com conclusão de subagentes delegados (falhas ainda avisam)
                    let delegated = tid.starts_with("thread:delegated-task:");
                    if status == "completed" && !delegated {
                        if ps.mark_notice(format!("{obj_id}:completed")) {
                            notices.push(T3Notice {
                                kind: NoticeKind::Completed,
                                title: comum::tr_pick("T3 Code · Concluído", "T3 Code · Run completed"),
                                sub,
                                thread_id: tid,
                            });
                        }
                    } else if status == "failed" {
                        if ps.mark_notice(format!("{obj_id}:failed")) {
                            notices.push(T3Notice {
                                kind: NoticeKind::Failed,
                                title: comum::tr_pick("T3 Code · Falhou", "T3 Code · Run failed"),
                                sub,
                                thread_id: tid,
                            });
                        }
                    }
                } else if et == "runtime-request.updated" && status == "pending" {
                    let kind = json_object_field(&payload, "kind").unwrap_or_default();
                    let nk = if kind == "user_input" {
                        NoticeKind::UserInput
                    } else {
                        NoticeKind::Approval
                    };
                    if ps.mark_notice(format!("{obj_id}:pending")) {
                        notices.push(T3Notice {
                            kind: nk,
                            title: if nk == NoticeKind::UserInput {
                                comum::tr_pick("T3 Code · Pergunta", "T3 Code · Input needed")
                            } else {
                                comum::tr_pick("T3 Code · Aprovação", "T3 Code · Approval needed")
                            },
                            sub,
                            thread_id: tid,
                        });
                    }
                }
            }
        }
        ps.last_seq = max_seq;
    }

    (
        Snapshot {
            server_alive,
            active_runs,
            running_subagents,
            pending_requests,
            active_root_thread_id,
            threads,
            pending_prompts,
        },
        notices,
    )
}

// ================= vigia de pasta (ReadDirectoryChangesW + fallback 3s/15s)

struct DirWatch {
    dir: HANDLE,
    ev: HANDLE,
    ov: Box<OVERLAPPED>,
    buf: Vec<u8>,
}

impl DirWatch {
    fn open(path: &Path) -> Option<Self> {
        let p = path.to_str()?;
        unsafe {
            let dir = CreateFileW(
                pc(&wz(p)),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                None,
            )
            .ok()?;
            let Ok(ev) = CreateEventW(None, true, false, None) else {
                let _ = CloseHandle(dir);
                return None;
            };
            let mut w = Self {
                dir,
                ev,
                ov: Box::default(),
                buf: vec![0u8; 32 * 1024],
            };
            if !w.arm() {
                return None;
            }
            Some(w)
        }
    }

    fn arm(&mut self) -> bool {
        unsafe {
            let _ = ResetEvent(self.ev);
            *self.ov = OVERLAPPED {
                hEvent: self.ev,
                ..Default::default()
            };
            ReadDirectoryChangesW(
                self.dir,
                self.buf.as_mut_ptr() as *mut c_void,
                self.buf.len() as u32,
                false,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                None,
                Some(&mut *self.ov),
                None,
            )
            .is_ok()
        }
    }

    /// Lê os eventos recebidos e diz se algum arquivo relevante do T3 Code mudou.
    fn drain_relevant(&mut self) -> bool {
        let mut got = 0u32;
        if unsafe { GetOverlappedResult(self.dir, &*self.ov, &mut got, false) }.is_err() || got == 0 {
            return true;
        }
        let mut relevant = false;
        let mut off = 0usize;
        unsafe {
            loop {
                let fi = &*(self.buf.as_ptr().add(off) as *const FILE_NOTIFY_INFORMATION);
                if matches!(
                    fi.Action,
                    FILE_ACTION_ADDED | FILE_ACTION_MODIFIED | FILE_ACTION_RENAMED_NEW_NAME
                ) {
                    let nlen = fi.FileNameLength as usize / 2;
                    let name = String::from_utf16_lossy(std::slice::from_raw_parts(fi.FileName.as_ptr(), nlen))
                        .to_lowercase();
                    if matches!(
                        name.as_str(),
                        "statev2.sqlite" | "statev2.sqlite-wal" | "statev2.sqlite-shm" | "server-runtime.json"
                    ) {
                        relevant = true;
                    }
                }
                if fi.NextEntryOffset == 0 {
                    break;
                }
                off += fi.NextEntryOffset as usize;
            }
        }
        relevant
    }
}

impl Drop for DirWatch {
    fn drop(&mut self) {
        unsafe {
            let _ = CancelIo(self.dir);
            let _ = CloseHandle(self.dir);
            let _ = CloseHandle(self.ev);
        }
    }
}

fn apply_poll_result(snap: Snapshot, notices: Vec<T3Notice>) -> bool {
    let active = snap.server_alive
        && (snap.active_runs > 0 || snap.running_subagents > 0 || snap.pending_requests > 0);
    let changed = {
        let mut g = shared().lock().unwrap();
        let snap_changed = g.snapshot != snap;
        if snap_changed {
            g.snapshot = snap;
        }
        let had_new = !notices.is_empty();
        for n in notices {
            if g.notices.len() >= 16 {
                g.notices.pop_front();
            }
            g.notices.push_back(n);
        }
        snap_changed || had_new
    };
    if changed {
        post_update();
    }
    active
}

fn watcher_loop() {
    let Some(dir) = userdata_dir() else {
        return;
    };
    let mut ps = PollState::new();
    let mut watch: Option<DirWatch> = None;
    let mut active = false;

    loop {
        if !dir.exists() {
            watch = None;
            active = apply_poll_result(Snapshot::default(), Vec::new());
            std::thread::sleep(std::time::Duration::from_secs(15));
            continue;
        }
        if watch.is_none() {
            watch = DirWatch::open(&dir);
            let (snap, notices) = poll_once(&dir, &mut ps);
            active = apply_poll_result(snap, notices);
        }

        let timeout_ms = if active { 3000 } else { 15000 };
        if let Some(w) = watch.as_mut() {
            let r = unsafe { WaitForSingleObject(w.ev, timeout_ms) };
            if r == WAIT_OBJECT_0 {
                let mut relevant = w.drain_relevant();
                if !w.arm() {
                    watch = None;
                }
                // Debounce de ~200 ms para agrupar rajadas no WAL sem travar streaming contínuo
                if relevant {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    if let Some(w2) = watch.as_mut() {
                        if unsafe { WaitForSingleObject(w2.ev, 0) } == WAIT_OBJECT_0 {
                            relevant |= w2.drain_relevant();
                            if !w2.arm() {
                                watch = None;
                            }
                        }
                    }
                }
                if relevant {
                    let (snap, notices) = poll_once(&dir, &mut ps);
                    active = apply_poll_result(snap, notices);
                }
            } else {
                // Poll de reserva (3 s ativo / 15 s ocioso)
                let (snap, notices) = poll_once(&dir, &mut ps);
                active = apply_poll_result(snap, notices);
            }
        } else {
            std::thread::sleep(std::time::Duration::from_millis(timeout_ms as u64));
            let (snap, notices) = poll_once(&dir, &mut ps);
            active = apply_poll_result(snap, notices);
        }
    }
}

// ================= trazer o T3 Code para a frente (ou abrir)

fn is_t3_name(s: &str) -> bool {
    let low = s.to_lowercase();
    low.contains("t3 code") || low.contains("t3code")
}

fn find_t3_window() -> Option<HWND> {
    struct Ctx {
        found: Option<HWND>,
    }
    unsafe extern "system" fn cb(h: HWND, lp: LPARAM) -> BOOL {
        if !IsWindowVisible(h).as_bool() || GetAncestor(h, GA_ROOT) != h || shell::nossa(h) {
            return BOOL(1);
        }
        let title = shell::window_text(h);
        let mut pid = 0u32;
        GetWindowThreadProcessId(h, Some(&mut pid));
        let exe = if pid != 0 { apps::exe_of_pid(pid) } else { String::new() };
        if is_t3_name(&title) || is_t3_name(&exe) {
            let ctx = &mut *(lp.0 as *mut Ctx);
            ctx.found = Some(h);
            return BOOL(0);
        }
        BOOL(1)
    }
    let mut ctx = Ctx { found: None };
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(&mut ctx as *mut Ctx as isize));
    }
    ctx.found
}

fn find_t3_exe() -> Option<String> {
    let la = std::env::var_os("LOCALAPPDATA")?;
    let programs = PathBuf::from(la).join("Programs");
    let entries = std::fs::read_dir(&programs).ok()?;
    let mut candidates = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if !name.contains("t3") || !e.path().is_dir() {
            continue;
        }
        if let Ok(files) = std::fs::read_dir(e.path()) {
            for f in files.flatten() {
                let p = f.path();
                let fn_low = f.file_name().to_string_lossy().to_lowercase();
                if fn_low.ends_with(".exe") && !fn_low.contains("uninstall") && is_t3_name(&fn_low) {
                    candidates.push(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    candidates.sort();
    candidates.into_iter().next()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn runtime_endpoint() -> (String, u16) {
    let Some(home) = std::env::var_os("USERPROFILE") else {
        return ("127.0.0.1".into(), 3773);
    };
    let dir = PathBuf::from(home).join(".t3").join("userdata");
    let Ok(raw) = std::fs::read_to_string(dir.join("server-runtime.json")) else {
        return ("127.0.0.1".into(), 3773);
    };
    let host = json_object_field(&raw, "host").unwrap_or_else(|| "127.0.0.1".into());
    let port = raw
        .find("\"port\":")
        .and_then(|i| {
            let s = raw[i + 7..].trim_start();
            let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
            s[..end].parse::<u16>().ok()
        })
        .unwrap_or(3773);
    (host, port)
}

fn output_with_timeout(
    command: &mut std::process::Command,
    timeout: std::time::Duration,
) -> Option<std::process::Output> {
    use std::process::Stdio;
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(40));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

static SESSION_TOKEN: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn issue_session_token() -> Option<String> {
    use std::os::windows::process::CommandExt;

    let home = std::env::var_os("USERPROFILE").map(PathBuf::from)?;
    let cmd_path = home.join(".t3").join("bin").join("t3.cmd");
    if !cmd_path.is_file() {
        return None;
    }
    let mut command = std::process::Command::new("cmd");
    command.args(["/C", &cmd_path.to_string_lossy(), "auth", "session", "issue", "--token-only"]);

    let output = output_with_timeout(
        command.creation_flags(0x0800_0000),
        std::time::Duration::from_secs(8),
    )
    .filter(|output| output.status.success())?;
    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    Some(token)
}

fn session_token() -> Option<String> {
    let cache = SESSION_TOKEN.get_or_init(|| Mutex::new(None));
    let mut cached = cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(token) = cached.as_ref() {
        return Some(token.clone());
    }
    let token = issue_session_token()?;
    *cached = Some(token.clone());
    Some(token)
}

fn discard_session_token(token: &str) {
    let cache = SESSION_TOKEN.get_or_init(|| Mutex::new(None));
    let mut cached = cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if cached.as_deref() == Some(token) {
        *cached = None;
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    h == "127.0.0.1" || h == "::1" || h.eq_ignore_ascii_case("localhost")
}

struct WinHttpHandle(*mut c_void);

impl WinHttpHandle {
    fn from_raw(handle: *mut c_void) -> Option<Self> {
        (!handle.is_null()).then_some(Self(handle))
    }
}

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn open_local_request(connection: *mut c_void, method: &str, path: &str) -> Option<WinHttpHandle> {
    let method = wz(method);
    let path = wz(path);
    let request = WinHttpHandle::from_raw(unsafe {
        WinHttpOpenRequest(
            connection,
            pc(&method),
            pc(&path),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_OPEN_REQUEST_FLAGS(0),
        )
    })?;
    // WinHTTP only accepts this option on a request handle. Keep local credentials on this endpoint.
    let disabled_features = WINHTTP_DISABLE_REDIRECTS.to_ne_bytes();
    unsafe {
        WinHttpSetOption(
            Some(request.0.cast_const()),
            WINHTTP_OPTION_DISABLE_FEATURE,
            Some(&disabled_features),
        )
        .ok()?;
    }
    Some(request)
}

fn winhttp_response_status(request: *mut c_void) -> Option<u32> {
    let mut status = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    unsafe {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&mut status as *mut u32).cast::<c_void>()),
            &mut size,
            std::ptr::null_mut(),
        )
        .ok()?;
    }
    Some(status)
}

fn winhttp_read_body(request: *mut c_void, limit: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut available = 0u32;
        unsafe {
            WinHttpQueryDataAvailable(request, &mut available).ok()?;
        }
        if available == 0 {
            return Some(body);
        }
        let remaining = limit.checked_sub(body.len())?;
        if remaining == 0 {
            return None;
        }
        let amount = (available as usize).min(8192).min(remaining);
        let mut chunk = vec![0u8; amount];
        let mut read = 0u32;
        unsafe {
            WinHttpReadData(
                request,
                chunk.as_mut_ptr().cast::<c_void>(),
                amount as u32,
                &mut read,
            )
            .ok()?;
        }
        if read == 0 {
            return Some(body);
        }
        body.extend_from_slice(&chunk[..read as usize]);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TicketError {
    Unauthorized,
    Failure,
}

fn request_websocket_ticket(connection: *mut c_void, token: &str) -> std::result::Result<String, TicketError> {
    let request = open_local_request(connection, "POST", "/api/auth/websocket-ticket/rpc")
        .ok_or(TicketError::Failure)?;

    let authorization = format!("Authorization: Bearer {token}\r\n");
    let headers: Vec<u16> = authorization.encode_utf16().collect();
    unsafe {
        if WinHttpSendRequest(request.0, Some(&headers), None, 0, 0, 0).is_err()
            || WinHttpReceiveResponse(request.0, std::ptr::null_mut()).is_err()
        {
            return Err(TicketError::Failure);
        }
    }
    let Some(status) = winhttp_response_status(request.0) else {
        return Err(TicketError::Failure);
    };
    if status == 401 {
        return Err(TicketError::Unauthorized);
    }
    if !(200..300).contains(&status) {
        return Err(TicketError::Failure);
    }

    let body = winhttp_read_body(request.0, 64 * 1024).ok_or(TicketError::Failure)?;
    let raw = std::str::from_utf8(&body).map_err(|_| TicketError::Failure)?;
    let ticket = json_object_field(raw, "ticket").ok_or(TicketError::Failure)?;
    if ticket.is_empty() || ticket.len() > 4096 {
        return Err(TicketError::Failure);
    }
    Ok(ticket)
}

fn encode_query_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

const RPC_BUFFER_SIZE: usize = 4096;

struct RpcIo {
    events: std::sync::mpsc::Sender<(u32, Option<WINHTTP_WEB_SOCKET_STATUS>)>,
    envelope: String,
    buffer: std::cell::UnsafeCell<[u8; RPC_BUFFER_SIZE]>,
}

// Only the dispatch worker issues receives and reads the buffer, after READ_COMPLETE.
// WinHTTP holds a reference until HANDLE_CLOSING, including on timeout.
unsafe impl Sync for RpcIo {}

unsafe extern "system" fn rpc_status_callback(
    _: *mut c_void,
    context: usize,
    status: u32,
    info: *mut c_void,
    info_len: u32,
) {
    if context == 0 {
        return;
    }
    let io = context as *const RpcIo;
    match status {
        WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING => unsafe {
            drop(std::sync::Arc::from_raw(io));
        },
        WINHTTP_CALLBACK_STATUS_READ_COMPLETE => {
            let frame = if !info.is_null()
                && info_len as usize == std::mem::size_of::<WINHTTP_WEB_SOCKET_STATUS>()
            {
                Some(unsafe { info.cast::<WINHTTP_WEB_SOCKET_STATUS>().read_unaligned() })
            } else {
                None
            };
            let _ = unsafe { &*io }.events.send((status, frame));
        }
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE
        | WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE
        | WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE
        | WINHTTP_CALLBACK_STATUS_REQUEST_ERROR => {
            let _ = unsafe { &*io }.events.send((status, None));
        }
        _ => {}
    }
}

fn dispatch_rpc_websocket(
    host: &str,
    port: u16,
    ticket: &str,
    rpc_envelope: String,
) -> Option<bool> {
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    const MAX_RESPONSE: usize = 1024 * 1024;
    let path = format!(
        "/ws?orchestrationProtocol=2&wsTicket={}",
        encode_query_component(ticket)
    );
    let session = WinHttpHandle::from_raw(unsafe {
        WinHttpOpen(
            w!("WacOS-T3Code/1.0"),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            WINHTTP_FLAG_ASYNC,
        )
    })?;
    unsafe { WinHttpSetTimeouts(session.0, 4000, 4000, 5000, 8000) }.ok()?;
    // Derived handles inherit this callback. The failure sentinel is (void*)-1.
    let previous_callback = unsafe {
        WinHttpSetStatusCallback(
            session.0,
            Some(rpc_status_callback),
            WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE
                | WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE
                | WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE
                | WINHTTP_CALLBACK_STATUS_READ_COMPLETE
                | WINHTTP_CALLBACK_STATUS_REQUEST_ERROR
                | WINHTTP_CALLBACK_STATUS_HANDLE_CREATED
                | WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING,
            0,
        )
    };
    if previous_callback.is_some_and(|callback| callback as usize == usize::MAX) {
        return None;
    }
    let wide_host = wz(host);
    let connection = WinHttpHandle::from_raw(unsafe {
        WinHttpConnect(session.0, pc(&wide_host), port, 0)
    })?;
    let request = open_local_request(connection.0, "GET", &path)?;
    unsafe {
        WinHttpSetOption(
            Some(request.0.cast_const()),
            WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET,
            None,
        )
    }.ok()?;

    let (events, receiver) = mpsc::channel();
    let io = Arc::new(RpcIo {
        events,
        envelope: rpc_envelope,
        buffer: std::cell::UnsafeCell::new([0; RPC_BUFFER_SIZE]),
    });
    let request_context = Arc::into_raw(Arc::clone(&io)) as usize;
    let context_bytes = request_context.to_ne_bytes();
    if unsafe {
        WinHttpSetOption(
            Some(request.0.cast_const()),
            WINHTTP_OPTION_CONTEXT_VALUE,
            Some(&context_bytes),
        )
    }.is_err() {
        unsafe { drop(Arc::from_raw(request_context as *const RpcIo)) };
        return None;
    }

    // HTTP timeout options do not provide a deadline for the upgraded socket.
    // Use one deadline for the upgrade, send, and all receive completions.
    let deadline = Instant::now() + Duration::from_secs(8);
    let wait = |expected| {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let (status, frame) = receiver.recv_timeout(remaining).ok()?;
        (status == expected && Instant::now() < deadline).then_some(frame)
    };
    unsafe { WinHttpSendRequest(request.0, None, None, 0, 0, request_context) }.ok()?;
    wait(WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE)?;
    unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) }.ok()?;
    wait(WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE)?;
    if winhttp_response_status(request.0) != Some(101) {
        return None;
    }
    let socket_context = Arc::into_raw(Arc::clone(&io)) as usize;
    let Some(websocket) = WinHttpHandle::from_raw(unsafe {
        WinHttpWebSocketCompleteUpgrade(request.0, socket_context)
    }) else {
        unsafe { drop(Arc::from_raw(socket_context as *const RpcIo)) };
        return None;
    };
    drop(request);

    if Instant::now() >= deadline || io.envelope.len() > u32::MAX as usize {
        return None;
    }
    if unsafe {
        WinHttpWebSocketSend(
            websocket.0.cast_const(),
            WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
            Some(io.envelope.as_bytes()),
        )
    } != 0 {
        return None;
    }
    wait(WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE)?;

    let mut response = Vec::new();
    // Drop cancels a pending receive without waiting for a close handshake.
    // The final callback releases the buffers even when the deadline expires.
    while Instant::now() < deadline {
        // These output parameters are only written in synchronous mode.
        let mut bytes_read = 0;
        let mut buffer_type = WINHTTP_WEB_SOCKET_BUFFER_TYPE(0);
        if unsafe {
            WinHttpWebSocketReceive(
                websocket.0.cast_const(),
                io.buffer.get().cast::<c_void>(),
                RPC_BUFFER_SIZE as u32,
                &mut bytes_read,
                &mut buffer_type,
            )
        } != 0 {
            return None;
        }
        let frame = wait(WINHTTP_CALLBACK_STATUS_READ_COMPLETE)??;
        match frame.eBufferType {
            WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE
            | WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE => continue,
            WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE
            | WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE => {}
            _ => return None,
        }
        let count = frame.dwBytesTransferred as usize;
        if count > RPC_BUFFER_SIZE || response.len() + count > MAX_RESPONSE {
            return None;
        }
        let buffer = unsafe { &*io.buffer.get() };
        response.extend_from_slice(&buffer[..count]);
        if frame.eBufferType == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE {
            continue;
        }
        if let Ok(reply) = std::str::from_utf8(&response) {
            if json_object_field(reply, "_tag").as_deref() == Some("Exit")
                && json_object_field(reply, "requestId").as_deref() == Some("1")
            {
                let success = json_object_raw_field(reply, "exit")
                    .and_then(|exit| json_object_field(exit, "_tag"))
                    .as_deref() == Some("Success");
                return Some(success && Instant::now() < deadline);
            }
        }
        response.clear();
    }
    None
}

fn dispatch_command(rpc_envelope: String, done: impl FnOnce(bool) + Send + 'static) {
    use std::sync::{Arc, Mutex};

    type Completion = Box<dyn FnOnce(bool) + Send + 'static>;
    let completion: Arc<Mutex<Option<Completion>>> = Arc::new(Mutex::new(Some(Box::new(done))));
    let worker_completion = Arc::clone(&completion);
    let worker = std::thread::Builder::new().spawn(move || {
        let finish = |ok: bool| {
            let callback = worker_completion
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(callback) = callback {
                callback(ok);
            }
        };
        let (host, port) = runtime_endpoint();
        if !is_loopback_host(&host) {
            finish(false);
            return;
        }
        let Some(mut token) = session_token() else {
            finish(false);
            return;
        };

        let Some(session) = WinHttpHandle::from_raw(unsafe {
            WinHttpOpen(
                w!("WacOS-T3Code/1.0"),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        }) else {
            finish(false);
            return;
        };
        if unsafe { WinHttpSetTimeouts(session.0, 4000, 4000, 5000, 8000) }.is_err() {
            finish(false);
            return;
        }
        let wide_host = wz(&host);
        let Some(connection) = WinHttpHandle::from_raw(unsafe {
            WinHttpConnect(session.0, pc(&wide_host), port, 0)
        }) else {
            finish(false);
            return;
        };

        let ticket = match request_websocket_ticket(connection.0, &token) {
            Ok(ticket) => ticket,
            Err(TicketError::Unauthorized) => {
                discard_session_token(&token);
                let Some(refreshed) = session_token() else {
                    finish(false);
                    return;
                };
                token = refreshed;
                match request_websocket_ticket(connection.0, &token) {
                    Ok(ticket) => ticket,
                    Err(_) => {
                        finish(false);
                        return;
                    }
                }
            }
            Err(TicketError::Failure) => {
                finish(false);
                return;
            }
        };
        finish(dispatch_rpc_websocket(&host, port, &ticket, rpc_envelope).unwrap_or(false));
    });
    if worker.is_err() {
        let callback = completion
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(callback) = callback {
            callback(false);
        }
    }
}

pub fn respond_approval(thread_id: &str, request_id: &str, decision: &str, done: impl FnOnce(bool) + Send + 'static) {
    let cmd_id = format!("wacos-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    let body = format!(
        "{{\"_tag\":\"Request\",\"id\":\"1\",\"tag\":\"orchestration.dispatchCommand\",\"payload\":{{\"type\":\"runtime-request.respond\",\"commandId\":\"{}\",\"threadId\":\"{}\",\"requestId\":\"{}\",\"decision\":\"{}\"}},\"headers\":[]}}",
        json_escape(&cmd_id),
        json_escape(thread_id),
        json_escape(request_id),
        json_escape(decision)
    );
    dispatch_command(body, done);
}

pub fn respond_user_input(thread_id: &str, request_id: &str, question_id: &str, answer: &str, done: impl FnOnce(bool) + Send + 'static) {
    let cmd_id = format!("wacos-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    let body = format!(
        "{{\"_tag\":\"Request\",\"id\":\"1\",\"tag\":\"orchestration.dispatchCommand\",\"payload\":{{\"type\":\"runtime-request.respond\",\"commandId\":\"{}\",\"threadId\":\"{}\",\"requestId\":\"{}\",\"answers\":{{\"{}\":\"{}\"}}}},\"headers\":[]}}",
        json_escape(&cmd_id),
        json_escape(thread_id),
        json_escape(request_id),
        json_escape(question_id),
        json_escape(answer)
    );
    dispatch_command(body, done);
}

pub fn focus_app() {
    if shell::foto() {
        return;
    }
    if let Some(a) = apps::list().iter_mut().find(|a| {
        !a.wins.is_empty()
            && (is_t3_name(&a.name) || is_t3_name(&a.exe) || is_t3_name(&a.launch) || is_t3_name(&a.id))
    }) {
        apps::activate(a);
        return;
    }
    if let Some(h) = find_t3_window() {
        unsafe {
            if IsIconic(h).as_bool() {
                let _ = ShowWindowAsync(h, SW_RESTORE);
            }
            shell::traz_pra_frente(h);
            let _ = SetForegroundWindow(h);
        }
        return;
    }
    if let Some(a) = apps::list()
        .iter_mut()
        .find(|a| is_t3_name(&a.name) || is_t3_name(&a.exe) || is_t3_name(&a.launch))
    {
        apps::activate(a);
        return;
    }
    if let Some(exe) = find_t3_exe() {
        log!("t3code: abrindo {exe}");
        shell::abrir_simples(&exe, "");
    }
}
