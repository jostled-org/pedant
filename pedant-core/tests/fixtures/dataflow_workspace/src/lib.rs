use std::net::TcpStream;
use std::sync::Mutex;

/// Direct call: `run()` calls `fetch()`.
fn fetch() {
    let _ = TcpStream::connect("127.0.0.1:8080");
}

/// Entry point calling `fetch`.
pub fn run() {
    fetch();
}

/// No function calls — returns a constant.
pub fn no_calls() -> i32 {
    42
}

/// Public function using network directly.
pub fn reachable_network() {
    let _ = TcpStream::connect("127.0.0.1:8080");
}

/// Private function, never called — unreachable dead code.
#[expect(
    dead_code,
    reason = "fixture input: the reachability tests need a private function nothing calls"
)]
fn unreachable_private() {
    let _ = TcpStream::connect("127.0.0.1:8080");
}

/// Reads env var and sends it over the network — taint path.
pub fn leak_env() {
    let key = std::env::var("SECRET").unwrap_or_default();
    let _ = TcpStream::connect(&*key);
}

/// Reads env var but only prints it — no taint flow to sink.
pub fn safe_env() {
    let path = std::env::var("PATH").unwrap_or_default();
    println!("{path}");
}

// --- Quality: dead store ---

fn compute_something() -> i32 {
    42
}

fn compute_other() -> i32 {
    99
}

fn use_value(x: i32) {
    println!("{x}");
}

/// Dead store: first value of `x` is overwritten before being read.
#[expect(
    unused_assignments,
    reason = "fixture input: the dead-store detector test needs the overwritten value"
)]
pub fn dead_store() {
    let mut x = compute_something();
    x = compute_other();
    use_value(x);
}

/// No dead store: first value is read before reassignment.
pub fn no_dead_store() {
    let mut x = compute_something();
    println!("{x}");
    x = compute_other();
    use_value(x);
}

// --- Quality: discarded result ---

/// Result from `remove_file` is discarded (not bound).
#[expect(
    unused_must_use,
    reason = "fixture input: the discarded-result detector test needs the unbound Result"
)]
pub fn discarded_result() {
    std::fs::remove_file("temp.txt");
}

/// Result is intentionally discarded with `let _ =` (caught by syntactic check).
pub fn discarded_result_bound() {
    let _ = std::fs::remove_file("temp.txt");
}

// --- Quality: partial error handling ---

/// Some paths handle the Result, others drop it silently.
pub fn partial_error_handling(flag: bool) -> String {
    let data = std::fs::read_to_string("file.txt");
    match flag {
        true => data.unwrap_or_default(),
        false => {
            drop(data);
            String::new()
        }
    }
}

// --- Performance: repeated call ---

fn expensive_compute(n: i32) -> i32 {
    n * n
}

fn use_both(a: i32, b: i32) {
    println!("{a} {b}");
}

/// Same function called twice with identical arguments.
pub fn repeated_call_same_args() {
    let a = expensive_compute(42);
    let b = expensive_compute(42);
    use_both(a, b);
}

/// Different arguments — no repeated call.
pub fn repeated_call_different_args() {
    let a = expensive_compute(1);
    let b = expensive_compute(2);
    use_both(a, b);
}

// --- Performance: unnecessary clone ---

fn consume(s: String) {
    println!("{s}");
}

/// Clone where original is never used after — clone was unnecessary.
pub fn unnecessary_clone(s: String) {
    let cloned = s.clone();
    consume(cloned);
}

/// Clone where original is used after — clone is necessary.
pub fn clone_needed(s: String) {
    let cloned = s.clone();
    consume(cloned);
    consume(s);
}

// --- Performance: allocation in loop ---

fn fill(v: &mut Vec<u8>) {
    v.push(1);
}

fn process(v: &[u8]) {
    println!("{}", v.len());
}

/// Vec allocated inside loop body on every iteration.
pub fn allocation_in_loop() {
    for _i in 0..100 {
        let mut v = Vec::<u8>::new();
        fill(&mut v);
        process(&v);
    }
}

// --- Performance: redundant collect ---

/// Collects into Vec then immediately re-iterates.
pub fn redundant_collect(items: &[i32]) -> i32 {
    let collected: Vec<i32> = items.iter().map(|item| item * 2).collect();
    collected.into_iter().sum()
}

// --- Concurrency: lock across await ---

async fn do_async_work() {
    std::future::pending::<()>().await;
}

/// Lock guard held across an await point — potential deadlock.
#[expect(
    clippy::await_holding_lock,
    reason = "fixture input: the lock-across-await detector test needs the held guard"
)]
pub async fn lock_across_await_direct() {
    let mutex = Mutex::new(42);
    let guard = mutex.lock().unwrap();
    do_async_work().await;
    drop(guard);
}

async fn helper_async() {
    std::future::pending::<()>().await;
}

/// Lock guard held across an async function call — cross-function await.
#[expect(
    clippy::await_holding_lock,
    reason = "fixture input: the lock-across-await detector test needs the held guard"
)]
pub async fn lock_across_await_cross_fn() {
    let mutex = Mutex::new(42);
    let guard = mutex.lock().unwrap();
    helper_async().await;
    drop(guard);
}

/// Lock guard dropped before await — safe pattern.
pub async fn lock_dropped_before_await() {
    let mutex = Mutex::new(42);
    let data = {
        let guard = mutex.lock().unwrap();
        *guard
    };
    do_async_work().await;
    use_value(data);
}

// --- Concurrency: inconsistent lock ordering ---

/// Locks m1 then m2.
pub fn lock_order_a(m1: &Mutex<()>, m2: &Mutex<()>) {
    let _a = m1.lock().unwrap();
    let _b = m2.lock().unwrap();
}

/// Locks m2 then m1 — inconsistent with lock_order_a.
pub fn lock_order_b(m1: &Mutex<()>, m2: &Mutex<()>) {
    let _b = m2.lock().unwrap();
    let _a = m1.lock().unwrap();
}

/// Locks m1 then m2 — consistent with lock_order_a.
pub fn lock_order_consistent(m1: &Mutex<()>, m2: &Mutex<()>) {
    let _a = m1.lock().unwrap();
    let _b = m2.lock().unwrap();
}

// --- Quality: immutable growable detection ---

/// Vec binding never mutated — should fire ImmutableGrowable.
pub fn immutable_vec() -> usize {
    let items: Vec<i32> = vec![1, 2, 3];
    items.len()
}

/// String binding never mutated — should fire ImmutableGrowable.
pub fn immutable_string() -> usize {
    let name: String = String::from("hello");
    name.len()
}

/// Vec mutated via push — should NOT fire.
pub fn mutated_vec() {
    let mut items = vec![0];
    items.push(1);
    items.push(2);
    println!("{}", items.len());
}

/// Vec returned from function — caller may mutate, should NOT fire.
pub fn returned_vec() -> Vec<i32> {
    let items = vec![1, 2, 3];
    items
}

/// Vec passed as &mut ref — should NOT fire.
fn passed_mut(v: &mut Vec<i32>) {
    v.push(1);
}

pub fn caller_passes_mut() {
    let mut items = Vec::new();
    passed_mut(&mut items);
    println!("{}", items.len());
}

// --- Quality: swallowed .ok() detection ---

fn fallible_io() -> Result<(), std::io::Error> {
    std::fs::remove_file("temp.txt")
}

/// .ok() on Result as statement — swallowed error.
pub fn swallowed_ok_statement() {
    fallible_io().ok();
}

/// let _ = expr.ok() — swallowed error.
pub fn swallowed_ok_let_underscore() {
    let _ = fallible_io().ok();
}

/// .ok() result is used — not swallowed.
pub fn ok_used() -> bool {
    let val = std::fs::read_to_string("x").ok();
    val.is_some()
}

/// write!().ok() is exempt per audit ledger convention.
pub fn write_ok_exempt() {
    use std::fmt::Write;
    let mut buf = String::new();
    write!(buf, "hello").ok();
    writeln!(buf, "world").ok();
    println!("{buf}");
}

// --- Concurrency: unobserved spawn detection ---

/// std::thread::spawn as statement — JoinHandle dropped.
pub fn unobserved_thread_spawn() {
    std::thread::spawn(|| {});
}

/// let _ = std::thread::spawn — JoinHandle explicitly discarded.
pub fn unobserved_thread_spawn_let_underscore() {
    let _ = std::thread::spawn(|| {});
}

/// JoinHandle bound and joined — observed spawn.
pub fn observed_thread_spawn() {
    let handle = std::thread::spawn(|| {});
    handle.join().ok();
}

/// Local fn named `spawn` — not std::thread, should not fire.
fn custom_spawn_impl(f: impl FnOnce()) {
    f();
}

pub fn custom_spawn() {
    custom_spawn_impl(|| {});
}

// --- Performance: repeated call on different receivers ---

/// One method, one empty argument list, two receivers: not a repeated call.
pub fn same_method_different_receivers(first: &[u8], second: &[u8]) -> usize {
    let a = first.len();
    let b = second.len();
    a + b
}

/// One method on one receiver twice: a repeated call.
pub fn same_method_same_receiver(first: &[u8]) -> usize {
    let a = first.len();
    let b = first.len();
    a + b
}

// --- Concurrency: await before the lock is taken ---

/// The await completes before the guard exists, so no guard is held across it.
pub async fn await_before_lock() {
    do_async_work().await;
    let mutex = Mutex::new(42);
    let guard = mutex.lock().unwrap();
    use_value(*guard);
}

// --- Concurrency: lock ordering across two methods with one name ---

/// Owner of the forward `acquire`.
pub struct ForwardLocker;

impl ForwardLocker {
    /// Locks `left` then `right`.
    pub fn acquire(left: &Mutex<()>, right: &Mutex<()>) {
        let _l = left.lock().unwrap();
        let _r = right.lock().unwrap();
    }
}

/// Owner of the reverse `acquire`.
pub struct ReverseLocker;

impl ReverseLocker {
    /// Locks `right` then `left` — inconsistent with `ForwardLocker::acquire`.
    pub fn acquire(left: &Mutex<()>, right: &Mutex<()>) {
        let _r = right.lock().unwrap();
        let _l = left.lock().unwrap();
    }
}

// --- Reachability: a private method that shares a public method's name ---

/// Owner of the public `shared_name`.
pub struct VisibleApi;

impl VisibleApi {
    /// Public entry point.
    pub fn shared_name() -> i32 {
        1
    }
}

/// Never constructed; its method is never called.
#[expect(
    dead_code,
    reason = "fixture input: the reachability test needs a type nothing constructs"
)]
struct HiddenImpl;

impl HiddenImpl {
    /// Private and never called: unreachable, whatever its name.
    #[expect(
        dead_code,
        reason = "fixture input: the reachability test needs a private method nothing calls"
    )]
    fn shared_name() -> i32 {
        let hidden_marker = 2;
        hidden_marker + 1
    }
}

// --- Taint: network source to process execution ---

/// Reads a command from the network and runs it — network-to-exec taint path.
pub fn exec_from_network() -> std::io::Result<()> {
    let payload = std::io::read_to_string(TcpStream::connect("127.0.0.1:8080")?)?;
    std::process::Command::new(&payload).status()?;
    Ok(())
}

// --- Performance: a method that changes its receiver ---

/// `next` takes `&mut self`: two calls on one receiver are two items, not a
/// repeated call.
pub fn stateful_method_twice(values: &[u8]) -> Option<(u8, u8)> {
    let mut it = values.iter();
    let first = it.next();
    let second = it.next();
    Some((*first?, *second?))
}

// --- Concurrency: a lock taken between two awaits ---

/// Only the await after the lock is held across.
#[allow(clippy::await_holding_lock)]
pub async fn lock_between_awaits() {
    do_async_work().await;
    let mutex = Mutex::new(7);
    let guard = mutex.lock().unwrap(); // taken between the awaits
    helper_async().await; // the guard is live here
    use_value(*guard);
}

// --- Identity: paths that name a definition ---

mod wire {
    /// A function inside an inline module.
    pub fn frame_len(frame: &[u8]) -> usize {
        frame.len()
    }
}

/// One path, two `#[cfg]` alternatives: the path names neither.
#[cfg(unix)]
fn platform_label() -> &'static str {
    "unix"
}

/// One path, two `#[cfg]` alternatives: the path names neither.
#[cfg(not(unix))]
fn platform_label() -> &'static str {
    "other"
}

// --- Reachability: a call through a trait reaches its implementation ---

pub trait Greeter {
    fn greet(&self) -> i32;
}

struct Quiet;

impl Greeter for Quiet {
    /// Private, and called only through the trait.
    fn greet(&self) -> i32 {
        let quiet_marker = 3;
        quiet_marker + 1
    }
}

/// Reaches `Quiet::greet` only through `Greeter::greet`.
pub fn greet_any<G: Greeter>(greeter: &G) -> i32 {
    greeter.greet()
}

/// Calls `greet_any` with the one implementation.
pub fn greet_quietly() -> i32 {
    greet_any(&Quiet) + wire::frame_len(platform_label().as_bytes()) as i32
}

// --- Taint: a stream is not a source of its own flows ---

/// The stream itself is network state, not data read from the network.
pub fn configure_stream() -> std::io::Result<()> {
    let stream = TcpStream::connect("127.0.0.1:8080")?;
    stream.set_nodelay(true)?;
    Ok(())
}

// --- Columns: non-ASCII text before a flow's sites ---

/// A taint flow whose source and sink each follow non-ASCII text on their line.
pub fn leak_env_after_accent() {
    let key = /* ü */ std::env::var("KEY").unwrap_or_default();
    let _ = /* é */ TcpStream::connect(&key);
}

// --- Reachability: a nested function in the middle of its outer one ---

/// Reachable, with a nested function it never calls in the middle of its body.
pub fn outer_with_nested() -> i32 {
    let before_nested = 1;
    #[expect(
        dead_code,
        reason = "fixture input: the reachability test needs a nested function nothing calls"
    )]
    fn nested_never_called() -> i32 {
        let nested_marker = 4;
        nested_marker + 1
    }
    let after_nested_marker = 5;
    before_nested + after_nested_marker
}
