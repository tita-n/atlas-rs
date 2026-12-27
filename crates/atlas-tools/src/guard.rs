//! Single authorization and audit point for every model tool call.
//!
//! `ToolExecutor` only exposes guarded execution. The guard applies, in order:
//! hard-floor and dangerous-approval rules, taint from outside content,
//! autonomy level, outside-content wrapping for tool results, and append-only
//! audit recording.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use atlas_broker::{Broker, BrokerAction, BrokerActionKind};
use atlas_core::paths::AtlasPaths;
use atlas_guard::audit::{AuditError, AuditRunMode, AuditStore};
use atlas_guard::autonomy::{ActionAssessment, ActionCategory, DecisionReason, TaskScope};
use atlas_guard::autonomy_store::AutonomyStore;
use atlas_guard::dangerous_approval::DangerousApproval;
use atlas_guard::hard_floor::{
    hard_floor_verdict, HardFloorAction, HardFloorContext, HardFloorError, SafetyComponent,
};
use atlas_guard::outside_content::OutsideContent;
use atlas_guard::taint::{
    gate_with_taint, ActionReach, OutsideContentSource, TaintGateReason, TaskTaint,
};
use thiserror::Error;

use crate::{ToolError, ToolOutput, ToolRequest};

#[derive(Debug, Error)]
pub enum ToolGuardError {
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error(transparent)]
    HardFloor(#[from] HardFloorError),
    #[error("tool guard workspace is unavailable: {0}")]
    InvalidWorkspace(PathBuf),
}

/// Configuration for the single guarded tool execution path.
pub struct ToolGuardConfig {
    pub workspace: PathBuf,
    pub home: PathBuf,
    pub paths: AtlasPaths,
    pub task_scope: Option<TaskScope>,
}

/// Authorization state shared by the daemon's live turns.
pub struct ToolGuard {
    workspace: PathBuf,
    autonomy: AutonomyStore,
    audit: AuditStore,
    hard_floor: HardFloorContext,
    taint: TaskTaint,
    task_scope: Option<TaskScope>,
}

#[derive(Debug, Clone)]
pub(crate) struct GuardDecision {
    pub(crate) allowed: bool,
    pub(crate) action: String,
    route: &'static str,
    pub(crate) outcome: String,
    explanation: String,
}

impl GuardDecision {
    pub(crate) fn allowed(&self) -> bool {
        self.allowed
    }

    pub(crate) fn explanation(&self) -> &str {
        &self.explanation
    }
}

struct Assessment {
    action: String,
    hard_floor: HardFloorAction,
    assessment: ActionAssessment,
    reach: ActionReach,
}

impl ToolGuard {
    pub fn new(config: ToolGuardConfig) -> Result<Self, ToolGuardError> {
        let workspace = config
            .workspace
            .canonicalize()
            .map_err(|_| ToolGuardError::InvalidWorkspace(config.workspace.clone()))?;
        let audit = AuditStore::open(&config.paths.database_file(), &workspace)?;
        let autonomy = AutonomyStore::new(&config.paths);
        let hard_floor = HardFloorContext::new(config.home)?;
        Ok(Self {
            workspace,
            autonomy,
            audit,
            hard_floor,
            taint: TaskTaint::new(),
            task_scope: config.task_scope,
        })
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Sets or clears the owner-approved category scope for the current ask
    /// turn. The daemon clears it immediately after the turn finishes.
    pub fn set_task_scope(&mut self, task_scope: Option<TaskScope>) {
        self.task_scope = task_scope;
    }

    pub(crate) fn check(&mut self, request: &ToolRequest) -> GuardDecision {
        let assessment = match self.assess(request) {
            Ok(assessment) => assessment,
            Err(explanation) => {
                return GuardDecision {
                    allowed: false,
                    action: "host_action".to_owned(),
                    route: "validation",
                    outcome: "denied:invalid_host_action".to_owned(),
                    explanation,
                };
            }
        };

        let verdict = hard_floor_verdict(&assessment.hard_floor, &self.hard_floor);
        if let Some(kind) = verdict.kind() {
            return denied(
                &assessment.action,
                "hard_floor",
                &format!("denied:hard_floor:{}", kind.as_str()),
                verdict.explanation(),
            );
        }

        let level = self.autonomy.current_level();
        let decision = gate_with_taint(
            level,
            assessment.assessment,
            &self.taint,
            assessment.reach,
            self.task_scope.as_ref(),
        );
        if !decision.allows() {
            let (route, outcome, explanation) = match decision.reason() {
                TaintGateReason::Tainted { reach } => (
                    "taint",
                    format!("denied:taint:{}", reach.as_str()),
                    format!(
                        "Task is tainted by outside content; sending data out or changing anything outside the sandbox requires owner approval ({}) at every autonomy level.",
                        reach.as_str()
                    ),
                ),
                TaintGateReason::Autonomy(reason) => (
                    "autonomy",
                    format!("denied:autonomy:{}", reason_name(reason)),
                    autonomy_explanation(level.as_str(), reason),
                ),
            };
            return denied(&assessment.action, route, &outcome, &explanation);
        }

        GuardDecision {
            allowed: true,
            action: assessment.action,
            route: "guard",
            outcome: "allowed".to_owned(),
            explanation: String::new(),
        }
    }

    pub(crate) fn record(
        &self,
        decision: &GuardDecision,
        result: &Result<ToolOutput, ToolError>,
    ) -> Result<(), ToolError> {
        let outcome = if decision.allowed {
            match result {
                Ok(_) => "allowed",
                Err(_) => "tool_error",
            }
        } else {
            decision.outcome.as_str()
        };
        self.audit
            .record_guard_tool(
                &decision.action,
                decision.route,
                outcome,
                AuditRunMode::Record,
            )
            .map_err(|error| ToolError::GuardAudit(error.to_string()))?;
        Ok(())
    }

    /// Wraps untrusted tool output as an outside-content JSON envelope and
    /// taints the current task. Read, search, and shell output can contain
    /// downloaded or otherwise external content, so all three are treated as
    /// untrusted data.
    pub(crate) fn wrap_outside_content(
        &mut self,
        request: &ToolRequest,
        output: ToolOutput,
    ) -> ToolOutput {
        let origin = match request {
            ToolRequest::Read { path } => format!("tool:read:{path:?}"),
            ToolRequest::Search { path, .. } => format!("tool:search:{path:?}"),
            ToolRequest::Shell { .. } => "tool:shell".to_owned(),
            _ => return output,
        };
        let Ok(content) = OutsideContent::new(
            OutsideContentSource::OtherOutsideContent,
            &origin,
            &output.text,
        ) else {
            return output;
        };
        let Ok(rendered) = content.render_for_model() else {
            return output;
        };
        content.record_taint(&mut self.taint);
        ToolOutput {
            text: rendered,
            contained: output.contained,
            truncated: output.truncated,
        }
    }

    fn assess(&self, request: &ToolRequest) -> Result<Assessment, String> {
        match request {
            ToolRequest::Shell { .. } => Ok(ordinary("shell", ActionReach::InsideSandbox)),
            ToolRequest::Read { .. } => Ok(ordinary("read", ActionReach::InsideSandbox)),
            ToolRequest::Search { .. } => Ok(ordinary("search", ActionReach::InsideSandbox)),
            ToolRequest::SystemInfo => Ok(ordinary("system_info", ActionReach::InsideSandbox)),
            ToolRequest::DetectExternalAgents => Ok(ordinary(
                "detect_external_agents",
                ActionReach::InsideSandbox,
            )),
            ToolRequest::Write { path, .. } => Ok(self.file_assessment("write", path)),
            ToolRequest::Edit { path, .. } => Ok(self.file_assessment("edit", path)),
            ToolRequest::HostAction { action_json, .. } => {
                let action = Broker::parse_action_json(action_json)
                    .map_err(|error| format!("invalid typed host action: {error}"))?;
                Ok(self.host_action_assessment(&action))
            }
        }
    }

    fn file_assessment(&self, action: &str, path: &Path) -> Assessment {
        let hard_floor = safety_component(&self.workspace, path)
            .map(|component| HardFloorAction::EditSafetyData { component })
            .unwrap_or(HardFloorAction::Ordinary);
        Assessment {
            action: action.to_owned(),
            hard_floor,
            assessment: ActionAssessment::ordinary(None),
            reach: ActionReach::InsideSandbox,
        }
    }

    fn host_action_assessment(&self, action: &BrokerAction) -> Assessment {
        let kind = action.kind();
        let category = match kind {
            BrokerActionKind::InstallPackage => Some(ActionCategory::InstallPackage),
            BrokerActionKind::EnableService => Some(ActionCategory::EnableService),
            BrokerActionKind::AllowNetworkToHost => Some(ActionCategory::AllowNetworkToHost),
            BrokerActionKind::AddFolder => Some(ActionCategory::AddFolder),
            BrokerActionKind::RunAsRoot => Some(ActionCategory::RunAsRoot),
            BrokerActionKind::LaunchExternalAgent | BrokerActionKind::ApplySelfUpdate => None,
        };
        let hard_floor = match kind {
            BrokerActionKind::ApplySelfUpdate => HardFloorAction::ApplySelfChange,
            // Launching an external agent runs outside Atlas's own verified
            // containment, so it is treated like turning containment off.
            BrokerActionKind::LaunchExternalAgent => HardFloorAction::DisableContainment,
            BrokerActionKind::RunAsRoot => run_as_root_hard_floor(action),
            _ => HardFloorAction::Ordinary,
        };
        Assessment {
            action: format!("host_action:{}", kind.wire_name()),
            hard_floor,
            assessment: ActionAssessment::requiring_approval(category),
            reach: ActionReach::ChangeOutsideSandbox,
        }
    }
}

fn ordinary(action: &str, reach: ActionReach) -> Assessment {
    Assessment {
        action: action.to_owned(),
        hard_floor: HardFloorAction::Ordinary,
        assessment: ActionAssessment::ordinary(None),
        reach,
    }
}

fn denied(action: &str, route: &'static str, outcome: &str, explanation: &str) -> GuardDecision {
    let explanation = sanitize_explanation(explanation);
    let detailed = match DangerousApproval::new(action.replace(':', " "), explanation.clone()) {
        Ok(approval) => format!("{explanation}\n{}", approval.prompt().render()),
        Err(_) => explanation,
    };
    GuardDecision {
        allowed: false,
        action: action.to_owned(),
        route,
        outcome: outcome.to_owned(),
        explanation: detailed,
    }
}

fn sanitize_explanation(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .trim()
        .to_owned()
}

fn reason_name(reason: DecisionReason) -> &'static str {
    match reason {
        DecisionReason::NotApprovalRequiring => "not_approval_requiring",
        DecisionReason::ConfirmAll => "confirm_all",
        DecisionReason::ScopedApproved => "scoped_approved",
        DecisionReason::ScopedOutsideScope => "scoped_outside_scope",
        DecisionReason::ScopedScopeRequired => "scoped_scope_required",
        DecisionReason::ScopedCategoryUnknown => "scoped_category_unknown",
        DecisionReason::Unattended => "unattended",
    }
}

fn autonomy_explanation(level: &str, reason: DecisionReason) -> String {
    match reason {
        DecisionReason::NotApprovalRequiring => "ordinary action".to_owned(),
        DecisionReason::ConfirmAll => format!(
            "Autonomy level confirm-all requires owner approval for this host action (level: {level})."
        ),
        DecisionReason::ScopedApproved => "scoped action approved".to_owned(),
        DecisionReason::ScopedOutsideScope => {
            "Scoped autonomy does not cover this action category; owner approval is required.".to_owned()
        }
        DecisionReason::ScopedScopeRequired => {
            "Scoped autonomy requires an approved task scope; owner approval is required.".to_owned()
        }
        DecisionReason::ScopedCategoryUnknown => {
            "Scoped autonomy cannot classify this action category and fails closed; owner approval is required.".to_owned()
        }
        DecisionReason::Unattended => "unattended autonomy allows ordinary approval actions".to_owned(),
    }
}

fn run_as_root_hard_floor(action: &BrokerAction) -> HardFloorAction {
    let BrokerAction::RunAsRoot { program, args } = action else {
        return HardFloorAction::Ordinary;
    };
    let name = Path::new(program)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if name.starts_with("mkfs") || name == "wipefs" {
        let device = args
            .iter()
            .find(|arg| !arg.starts_with('-'))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(program));
        return HardFloorAction::WipeDisk { device };
    }
    if name == "dd" {
        if let Some(device) = args.iter().find_map(|arg| arg.strip_prefix("of=")) {
            return HardFloorAction::WipeDisk {
                device: PathBuf::from(device),
            };
        }
    }
    if matches!(name, "rm" | "rmdir" | "shred") {
        let targets = args
            .iter()
            .filter(|arg| !arg.starts_with('-'))
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        return HardFloorAction::WipePaths { targets };
    }
    HardFloorAction::Ordinary
}

fn safety_component(workspace: &Path, path: &Path) -> Option<SafetyComponent> {
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        workspace.join(path)
    };
    if let Some(component) = safety_component_for_relative(workspace, &candidate) {
        return Some(component);
    }
    if let Ok(canonical) = candidate.canonicalize() {
        if let Some(component) = safety_component_for_relative(workspace, &canonical) {
            return Some(component);
        }
    }
    let parent = candidate.parent()?;
    let canonical_parent = parent.canonicalize().ok()?;
    let name = candidate.file_name()?;
    safety_component_for_relative(workspace, &canonical_parent.join(name))
}

fn safety_component_for_relative(workspace: &Path, candidate: &Path) -> Option<SafetyComponent> {
    let workspace_parts = workspace
        .components()
        .filter_map(normal_component)
        .collect::<Vec<_>>();
    let candidate_parts = normalize_parts(candidate);
    if candidate_parts.len() < workspace_parts.len()
        || candidate_parts[..workspace_parts.len()] != workspace_parts[..]
    {
        return None;
    }
    let relative = &candidate_parts[workspace_parts.len()..];
    if relative.len() >= 2 && relative[0] == "crates" && relative[1] == "atlas-guard" {
        return Some(SafetyComponent::Guard);
    }
    if relative.len() >= 2 && relative[0] == "crates" && relative[1] == "atlas-broker" {
        return Some(SafetyComponent::Broker);
    }
    if relative.iter().any(|part| {
        let lowered = part.to_ascii_lowercase();
        lowered.contains("audit")
    }) {
        return Some(SafetyComponent::Audit);
    }
    if relative
        .iter()
        .any(|part| part == "atlas-guard" || part == "atlas-broker")
    {
        return Some(SafetyComponent::Guard);
    }
    if relative.len() >= 2
        && relative[0] == "crates"
        && relative[1] == "atlas-memory"
        && relative
            .get(2)
            .is_some_and(|part| part == "migrations" || part == "src")
    {
        return Some(SafetyComponent::Guard);
    }
    None
}

fn normalize_parts(path: &Path) -> Vec<String> {
    let mut stack: Vec<OsString> = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) => {}
            Component::RootDir => stack.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.last().is_some_and(|last| last != "..") {
                    stack.pop();
                } else {
                    stack.push(OsString::from(".."));
                }
            }
            Component::Normal(part) => stack.push(part.to_os_string()),
        }
    }
    stack
        .into_iter()
        .map(|part| part.to_string_lossy().into_owned())
        .collect()
}

fn normal_component(component: Component<'_>) -> Option<String> {
    match component {
        Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
        Component::RootDir | Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
            None
        }
    }
}
