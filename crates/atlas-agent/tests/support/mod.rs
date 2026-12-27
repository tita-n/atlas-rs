use std::path::Path;
use std::sync::{Arc, Mutex};

use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_tools::{ToolGuard, ToolGuardConfig};

pub struct TestGuard {
    _tmp: tempfile::TempDir,
    pub guard: Arc<Mutex<ToolGuard>>,
}

pub fn test_guard(workspace: &Path) -> TestGuard {
    let tmp = tempfile::tempdir().expect("guard xdg");
    let base = tmp.path();
    let paths = AtlasPaths::resolve(&XdgEnv {
        home: Some(base.join("home")),
        xdg_config_home: Some(base.join("config")),
        xdg_data_home: Some(base.join("data")),
        xdg_cache_home: Some(base.join("cache")),
        xdg_state_home: Some(base.join("state")),
        xdg_runtime_dir: Some(base.join("runtime")),
    })
    .expect("paths");
    paths.ensure_private_dirs().expect("private dirs");
    let guard = ToolGuard::new(ToolGuardConfig {
        workspace: workspace.to_path_buf(),
        home: base.join("home"),
        paths,
        task_scope: None,
    })
    .expect("tool guard");
    TestGuard {
        _tmp: tmp,
        guard: Arc::new(Mutex::new(guard)),
    }
}
