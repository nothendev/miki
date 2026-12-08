//! JNI entry points. Java owns the VPN descriptor; Rust owns the runtime and
//! endpoint. Session IDs allow cancellation before the worker enters nativeRun.
use std::{
    collections::HashMap,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicI64, Ordering},
    },
};

use anyhow::{Context, Result, ensure};
use jni::{
    JNIEnv,
    objects::{GlobalRef, JClass, JObject, JString},
    sys::{jboolean, jint, jlong, jstring},
};
use tokio::sync::watch;

use crate::{identity, mobile, transport, tunnel};

struct Session {
    stop: watch::Sender<bool>,
    network: watch::Sender<transport::NetworkState>,
    stats: Arc<crate::stats::Stats>,
}

static SESSIONS: OnceLock<Mutex<HashMap<i64, Session>>> = OnceLock::new();
static NEXT_SESSION: AtomicI64 = AtomicI64::new(1);
static ANDROID_CONTEXT: Mutex<Option<GlobalRef>> = Mutex::new(None);

fn sessions() -> &'static Mutex<HashMap<i64, Session>> {
    SESSIONS.get_or_init(Mutex::default)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_initialize(
    mut env: JNIEnv,
    _: JClass,
    context: JObject,
) {
    boundary(&mut env, |env| {
        let mut installed = ANDROID_CONTEXT.lock().unwrap();
        if installed.is_none() {
            let context = env.new_global_ref(context)?;
            let vm = env.get_java_vm()?;
            // This app is the sole installer. The application reference stays
            // alive for the process lifetime, as required by iroh/ndk-context.
            unsafe {
                iroh::dns::install_android_jni_context(
                    vm.get_java_vm_pointer().cast(),
                    context.as_obj().as_raw().cast(),
                );
            }
            *installed = Some(context);
        }
        Ok(())
    });
}

fn boundary<T: Default>(
    env: &mut JNIEnv<'_>,
    work: impl FnOnce(&mut JNIEnv<'_>) -> Result<T>,
) -> T {
    match catch_unwind(AssertUnwindSafe(|| work(env))) {
        Ok(Ok(value)) => value,
        result => {
            let message = match result {
                Ok(Err(error)) => format!("{error:#}"),
                Err(_) => "native tunnel failed unexpectedly".into(),
                _ => unreachable!(),
            };
            let _ = env.throw_new("java/lang/IllegalStateException", message);
            T::default()
        }
    }
}

fn string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Result<String> {
    Ok(env.get_string(value)?.into())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_configJson(
    mut env: JNIEnv,
    _: JClass,
    text: JString,
) -> jstring {
    boundary(&mut env, |env| {
        let text = string(env, &text)?;
        Ok(env.new_string(crate::editor::model(&text)?)?.into_raw())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_updateConfig(
    mut env: JNIEnv,
    _: JClass,
    text: JString,
    patch: JString,
) -> jstring {
    boundary(&mut env, |env| {
        let text = string(env, &text)?;
        let patch = string(env, &patch)?;
        Ok(env
            .new_string(crate::editor::apply(&text, &patch)?)?
            .into_raw())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_identity(
    mut env: JNIEnv,
    _: JClass,
    path: JString,
) -> jstring {
    boundary(&mut env, |env| {
        let path = string(env, &path)?;
        let path = Path::new(&path);
        let key = if path.exists() {
            identity::load(path)?
        } else {
            identity::generate(path)?
        };
        Ok(env.new_string(key.public().to_string())?.into_raw())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_prepare(
    mut env: JNIEnv,
    _: JClass,
    text: JString,
    path: JString,
) -> jstring {
    boundary(&mut env, |env| {
        let text = string(env, &text)?;
        let path = string(env, &path)?;
        let config = mobile::configuration(&text, Path::new(&path))?;
        let key = identity::load(&config.secret_key_file)?;
        config.validate_identity(key.public())?;
        Ok(env
            .new_string(serde_json::to_string(&mobile::spec(&config))?)?
            .into_raw())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_createSession(mut env: JNIEnv, _: JClass) -> jlong {
    boundary(&mut env, |_| {
        let id = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        let (stop, _) = watch::channel(false);
        let (network, _) = watch::channel(transport::NetworkState { online: false });
        sessions().lock().unwrap().insert(
            id,
            Session {
                stop,
                network,
                stats: Arc::default(),
            },
        );
        Ok(id)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_stop(mut env: JNIEnv, _: JClass, id: jlong) {
    boundary(&mut env, |_| {
        if let Some(session) = sessions().lock().unwrap().get(&id) {
            session.stop.send_replace(true);
        }
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_releaseSession(mut env: JNIEnv, _: JClass, id: jlong) {
    boundary(&mut env, |_| {
        if let Some(session) = sessions().lock().unwrap().remove(&id) {
            session.stop.send_replace(true);
        }
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_networkChanged(
    mut env: JNIEnv,
    _: JClass,
    id: jlong,
    online: jboolean,
) {
    boundary(&mut env, |_| {
        if let Some(session) = sessions().lock().unwrap().get(&id) {
            session.network.send_replace(transport::NetworkState {
                online: online != 0,
            });
        }
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_stats(
    mut env: JNIEnv,
    _: JClass,
    id: jlong,
) -> jstring {
    boundary(&mut env, |env| {
        let snapshot = sessions()
            .lock()
            .unwrap()
            .get(&id)
            .map(|session| session.stats.snapshot())
            .unwrap_or_default();
        Ok(env.new_string(snapshot.to_string())?.into_raw())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_miki_Native_run(
    mut env: JNIEnv,
    _: JClass,
    id: jlong,
    text: JString,
    path: JString,
    fd: jint,
    service: JObject,
) {
    boundary(&mut env, |env| {
        let text = string(env, &text)?;
        let path = string(env, &path)?;
        let config = mobile::configuration(&text, Path::new(&path))?;
        ensure!(
            !config.peers.is_empty(),
            "add at least one peer before connecting"
        );
        let key = identity::load(&config.secret_key_file)?;
        config.validate_identity(key.public())?;
        let (mut stop, mut network, stats) = {
            let sessions = sessions().lock().unwrap();
            let session = sessions.get(&id).context("VPN session was released")?;
            (
                session.stop.subscribe(),
                session.network.subscribe(),
                session.stats.clone(),
            )
        };
        if *stop.borrow() {
            return Ok(());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let mut device = tunnel::from_android_fd(fd, config.interface.mtu)?;
            let endpoint = tokio::select! {
                result = transport::bind(&config, key) => result?,
                _ = stop.wait_for(|value| *value) => return Ok(()),
            };
            let result = async {
                env.call_method(&service, "onNativeReady", "()V", &[])?;
                let options = transport::RunOptions { network: Some(network.clone()), stats, ..Default::default() };
                let network_changes = async {
                    while network.changed().await.is_ok() {
                        endpoint.network_change().await;
                    }
                    Ok(())
                };
                tokio::select! {
                    result = tunnel::run_with_options(&mut device, &config, endpoint.clone(), options) => result,
                    _ = stop.wait_for(|value| *value) => Ok(()),
                    result = network_changes => result,
                }
            }
            .await;
            endpoint.close().await;
            result
        })
    });
}
