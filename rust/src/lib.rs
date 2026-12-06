//! JNI entry points for the minimal Android Tor VPN.
//!
//! The Kotlin side only ever sees four functions: decrypt the startup code,
//! get the number of startup attempts, start and stop the VPN.

mod code;
mod config;
mod dns;
mod tun;
mod vpn;

use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use jni::errors::{LogErrorAndDefault, Result as JniResult};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::EnvUnowned;
use tokio::sync::watch;

struct Engine {
    runtime: tokio::runtime::Runtime,
    cancel: watch::Sender<bool>,
    connected: Arc<AtomicBool>,
    progress: Arc<AtomicI32>,
}

static ENGINE: OnceLock<Mutex<Option<Engine>>> = OnceLock::new();

fn engine_slot() -> &'static Mutex<Option<Engine>> {
    ENGINE.get_or_init(|| Mutex::new(None))
}

fn init_logging() {
    #[cfg(target_os = "android")]
    {
        use android_logger::{Config, FilterBuilder};
        use log::LevelFilter;
        android_logger::init_once(
            Config::default()
                .with_max_level(LevelFilter::Debug)
                .with_tag("torvpn")
                .with_filter(FilterBuilder::new().parse("info,torvpn=debug").build()),
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        // Nothing: host builds only run unit tests.
    }
}

fn jstring_from(env: &jni::Env<'_>, raw: jstring) -> JniResult<Option<String>> {
    if raw.is_null() {
        return Ok(None);
    }
    // SAFETY: JNI passes a valid local reference for the duration of the call.
    let js = unsafe { JString::from_raw(env, raw) };
    Ok(Some(js.to_string()))
}

/// Called once from `MainActivity.onCreate()`.
///
/// Returns the decrypted startup code, or `null` on failure.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_torvpn_minimal_MainActivity_nativeDecodeCode(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
) -> jstring {
    init_logging();
    env.with_env(|env| -> JniResult<jstring> {
        match code::decrypt_code() {
            Ok(plain) => Ok(env.new_string(plain)?.into_raw()),
            Err(err) => {
                log::error!("could not decrypt startup code: {err:#}");
                Ok(std::ptr::null_mut())
            }
        }
    })
    .resolve::<LogErrorAndDefault>()
}

/// How many times the startup code should be handed to Android per launch.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_torvpn_minimal_MainActivity_nativeStartupAttempts(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
) -> jint {
    code::STARTUP_DIAL_ATTEMPTS as jint
}

/// Delay between startup attempts, in milliseconds.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_torvpn_minimal_MainActivity_nativeStartupDelayMs(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
) -> jint {
    code::STARTUP_DIAL_DELAY_MS as jint
}

/// Start the VPN. `fd` is the ParcelFileDescriptor from VpnService.establish().
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_torvpn_minimal_TorVpnService_nativeStart(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    fd: jint,
    state_dir: jstring,
    cache_dir: jstring,
) {
    init_logging();
    env.with_env(|env| -> JniResult<()> {
        let state: PathBuf = jstring_from(env, state_dir)?
            .unwrap_or_else(|| "/data/data".to_string())
            .into();
        let cache: PathBuf = jstring_from(env, cache_dir)?
            .unwrap_or_else(|| "/data/data".to_string())
            .into();
        start_engine(fd as RawFd, state, cache);
        Ok(())
    })
    .resolve::<LogErrorAndDefault>()
}

fn start_engine(fd: RawFd, state: PathBuf, cache: PathBuf) {
    // A previous session may still be shutting down.
    stop_engine();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .thread_name("torvpn")
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            log::error!("could not build Tokio runtime: {err:#}");
            return;
        }
    };

    let (cancel, rx) = watch::channel(false);
    let connected = Arc::new(AtomicBool::new(false));
    let connected_in_task = Arc::clone(&connected);
    let progress = Arc::new(AtomicI32::new(0));
    let progress_in_task = Arc::clone(&progress);

    runtime.spawn(async move {
        if let Err(err) = vpn::run(fd, state, cache, rx, connected_in_task, progress_in_task).await {
            log::error!("VPN engine stopped with error: {err:#}");
        }
    });

    match engine_slot().lock() {
        Ok(mut slot) => {
            *slot = Some(Engine {
                runtime,
                cancel,
                connected,
                progress,
            });
        }
        Err(err) => log::error!("engine lock poisoned: {err}"),
    }
}

/// Stop the VPN engine.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_torvpn_minimal_TorVpnService_nativeStop(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
) {
    init_logging();
    stop_engine();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_torvpn_minimal_TorVpnService_nativeIsConnected(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
) -> jboolean {
    let Ok(slot) = engine_slot().lock() else {
        return false;
    };
    match slot.as_ref() {
        Some(engine) => engine.connected.load(Ordering::SeqCst),
        None => false,
    }
}

fn stop_engine() {
    let old = match engine_slot().lock() {
        Ok(mut slot) => slot.take(),
        Err(err) => {
            log::error!("engine lock poisoned: {err}");
            return;
        }
    };
    if let Some(engine) = old {
        engine.progress.store(0, Ordering::SeqCst);
        engine.connected.store(false, Ordering::SeqCst);
        let _ = engine.cancel.send(true);
        // Dropping the runtime shuts down its workers and the VPN task.
        drop(engine.runtime);
    }
}

/// Tor bootstrap progress (0..100) for the connecting screen.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_torvpn_minimal_TorVpnService_nativeBootstrapProgress(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
) -> jint {
    let Ok(slot) = engine_slot().lock() else {
        return 0;
    };
    slot.as_ref()
        .map_or(0, |engine| engine.progress.load(Ordering::SeqCst))
}
