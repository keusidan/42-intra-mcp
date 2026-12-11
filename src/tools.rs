//! MCP tools over the 42 intra API, acting as the authorized user.

use crate::ft::{FtError, FtResponse};
use crate::oauth::{GrantId, Shared};
use http::request::Parts;
use reqwest::Method;
use rmcp::handler::server::common::Extension;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock as Content, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};

type Q = Vec<(String, String)>;

#[derive(Clone)]
pub struct IntraServer {
    st: Shared,
    tool_router: ToolRouter<Self>,
}

// ---------- parameters ----------

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct Paging {
    /// Page number, starting at 1.
    pub page: Option<u32>,
    /// Items per page (1-100, default 30).
    pub per_page: Option<u32>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ProfileArgs {
    /// Return the full JSON instead of a summary. The full profile is large.
    pub full: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UserArgs {
    /// 42 login (e.g. "norminet") or numeric user id.
    pub user: String,
    /// Return the full JSON instead of a summary.
    pub full: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ProjectsUsersArgs {
    /// 42 login or user id. Defaults to the authorized user.
    pub user: Option<String>,
    /// Filter by status, e.g. "in_progress", "finished", "waiting_for_correction", "searching_a_group".
    pub status: Option<String>,
    /// Filter by cursus id (21 is the 42 cursus).
    pub cursus_id: Option<u64>,
    #[serde(flatten)]
    pub paging: Paging,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ScaleTeamsArgs {
    /// "as_corrector" (you evaluate), "as_corrected" (you are evaluated), or omitted for both.
    pub role: Option<String>,
    /// Only evaluations that have not happened yet.
    pub future_only: Option<bool>,
    #[serde(flatten)]
    pub paging: Paging,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IdArgs {
    /// Numeric id.
    pub id: u64,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct FutureArgs {
    /// Only future entries (default true).
    pub future_only: Option<bool>,
    #[serde(flatten)]
    pub paging: Paging,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectArgs {
    /// Project id or slug (e.g. "libft", "42cursus-minishell").
    pub project: String,
    #[serde(flatten)]
    pub paging: Paging,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct OptUserArgs {
    /// 42 login or user id. Defaults to the authorized user.
    pub user: Option<String>,
    #[serde(flatten)]
    pub paging: Paging,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct CampusArgs {
    /// Campus id. Defaults to the authorized user's primary campus (42 Tokyo is 26).
    pub campus_id: Option<u64>,
    /// Only future entries (default true). Ignored for locations.
    pub future_only: Option<bool>,
    #[serde(flatten)]
    pub paging: Paging,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateSlotArgs {
    /// Start, ISO 8601 with offset (e.g. "2026-12-12T10:00:00+09:00"). 42 rounds to 15 minutes.
    pub begin_at: String,
    /// End, ISO 8601 with offset. Slots longer than 15 minutes are split by 42.
    pub end_at: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SlotIdArgs {
    /// Slot id (from list_my_slots).
    pub slot_id: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EventIdArgs {
    /// Event id (from list_campus_events).
    pub event_id: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExamIdArgs {
    /// Exam id (from list_campus_exams).
    pub exam_id: u64,
}

// ---------- helpers ----------

fn tool_err(msg: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![Content::text(msg.into())])
}

fn ft_err(e: FtError) -> CallToolResult {
    tool_err(e.to_string())
}

/// A login or id that is safe to put in a URL path segment.
fn path_segment(s: &str) -> Result<&str, CallToolResult> {
    let ok = !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok { Ok(s) } else { Err(tool_err(format!("invalid login, id or slug: {s:?}"))) }
}

fn paging_query(p: &Paging) -> Q {
    let mut q = Q::new();
    if let Some(n) = p.page {
        q.push(("page[number]".into(), n.max(1).to_string()));
    }
    if let Some(n) = p.per_page {
        q.push(("page[size]".into(), n.clamp(1, 100).to_string()));
    }
    q
}

fn render(resp: FtResponse) -> CallToolResult {
    let value = if resp.body.is_array() {
        json!({
            "pagination": {"page": resp.page, "per_page": resp.per_page, "total": resp.total},
            "items": resp.body,
        })
    } else if resp.body.is_null() {
        json!({"status": resp.status, "result": "ok"})
    } else {
        resp.body
    };
    CallToolResult::success(vec![Content::text(value.to_string())])
}

/// Keep the useful parts of a `/v2/me` or `/v2/users/:id` body.
pub fn summarize_user(u: &Value) -> Value {
    let pick = |v: &Value, keys: &[&str]| -> Value {
        let mut m = Map::new();
        for k in keys {
            if let Some(x) = v.get(*k) {
                m.insert((*k).to_string(), x.clone());
            }
        }
        Value::Object(m)
    };
    let arr = |key: &str, f: &dyn Fn(&Value) -> Value| -> Value {
        Value::Array(u.get(key).and_then(Value::as_array).map(|a| a.iter().map(f).collect()).unwrap_or_default())
    };
    let mut out = pick(
        u,
        &[
            "id", "login", "displayname", "kind", "staff?", "correction_point", "wallet", "pool_month",
            "pool_year", "location", "alumni?", "active?", "image",
        ],
    );
    if let Some(img) = out.get_mut("image") {
        *img = img.get("link").cloned().unwrap_or(Value::Null);
    }
    let o = out.as_object_mut().unwrap();
    o.insert(
        "cursus".into(),
        arr("cursus_users", &|cu| {
            json!({
                "cursus": cu.pointer("/cursus/name"),
                "cursus_id": cu.get("cursus_id"),
                "level": cu.get("level"),
                "grade": cu.get("grade"),
                "begin_at": cu.get("begin_at"),
                "blackholed_at": cu.get("blackholed_at"),
                "end_at": cu.get("end_at"),
            })
        }),
    );
    o.insert("campus".into(), arr("campus", &|c| pick(c, &["id", "name", "time_zone"])));
    let projects: Vec<Value> = u
        .get("projects_users")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|p| p.get("status").and_then(Value::as_str) != Some("finished"))
                .map(|p| {
                    json!({
                        "project": p.pointer("/project/slug"),
                        "status": p.get("status"),
                        "final_mark": p.get("final_mark"),
                        "validated?": p.get("validated?"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    o.insert("projects_not_finished".into(), Value::Array(projects));
    o.insert("note".into(), json!("summary; pass full=true for everything"));
    out
}

impl IntraServer {
    pub fn new(st: Shared) -> Self {
        Self { st, tool_router: Self::tool_router() }
    }

    fn grant(parts: &Parts) -> Result<String, McpError> {
        parts
            .extensions
            .get::<GrantId>()
            .map(|g| g.0.clone())
            .ok_or_else(|| McpError::invalid_request("not authenticated", None))
    }

    async fn call(&self, parts: &Parts, method: Method, path: &str, query: Q, form: Option<Q>) -> Result<CallToolResult, McpError> {
        let grant = Self::grant(parts)?;
        Ok(match self.st.call_ft(&grant, method, path, &query, form.as_deref()).await {
            Ok(r) => render(r),
            Err(e) => ft_err(e),
        })
    }

    async fn me(&self, parts: &Parts) -> Result<Result<crate::store::FtUser, CallToolResult>, McpError> {
        let grant = Self::grant(parts)?;
        Ok(self.st.user(&grant).await.map_err(ft_err))
    }

    /// `user` or, when absent, the authorized user's id, as a path segment.
    async fn user_or_me(&self, parts: &Parts, user: Option<&str>) -> Result<Result<String, CallToolResult>, McpError> {
        Ok(match user {
            Some(u) => path_segment(u).map(str::to_string),
            None => self.me(parts).await?.map(|u| u.id.to_string()),
        })
    }

    async fn campus_or_primary(&self, parts: &Parts, campus: Option<u64>) -> Result<Result<u64, CallToolResult>, McpError> {
        if let Some(c) = campus {
            return Ok(Ok(c));
        }
        Ok(self
            .me(parts)
            .await?
            .and_then(|u| u.campus_id.ok_or_else(|| tool_err("no primary campus found; pass campus_id"))))
    }

    async fn profile(&self, parts: &Parts, path: &str, full: bool) -> Result<CallToolResult, McpError> {
        let grant = Self::grant(parts)?;
        Ok(match self.st.call_ft(&grant, Method::GET, path, &[], None).await {
            Ok(r) if full => render(r),
            Ok(r) => CallToolResult::success(vec![Content::text(summarize_user(&r.body).to_string())]),
            Err(e) => ft_err(e),
        })
    }
}

macro_rules! try_tool {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(r) => return Ok(r),
        }
    };
}

#[tool_router]
impl IntraServer {
    // ----- read -----

    #[tool(description = "Your own 42 intra profile: login, level, cursus, campus, wallet, correction points, unfinished projects.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn get_me(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ProfileArgs>) -> Result<CallToolResult, McpError> {
        self.profile(&parts, "/v2/me", a.full.unwrap_or(false)).await
    }

    #[tool(description = "Another 42 user's public profile by login or id.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn get_user(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<UserArgs>) -> Result<CallToolResult, McpError> {
        let user = try_tool!(path_segment(&a.user));
        self.profile(&parts, &format!("/v2/users/{user}"), a.full.unwrap_or(false)).await
    }

    #[tool(description = "Projects of a user (default: you) with status and marks.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_projects_users(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ProjectsUsersArgs>) -> Result<CallToolResult, McpError> {
        let user = try_tool!(self.user_or_me(&parts, a.user.as_deref()).await?);
        let mut q = paging_query(&a.paging);
        if let Some(s) = &a.status {
            q.push(("filter[status]".into(), s.clone()));
        }
        if let Some(c) = a.cursus_id {
            q.push(("filter[cursus]".into(), c.to_string()));
        }
        self.call(&parts, Method::GET, &format!("/v2/users/{user}/projects_users"), q, None).await
    }

    #[tool(description = "Your evaluations (scale teams): as corrector, as corrected, or both.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_scale_teams(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ScaleTeamsArgs>) -> Result<CallToolResult, McpError> {
        let path = match a.role.as_deref() {
            None | Some("") | Some("all") => "/v2/me/scale_teams".to_string(),
            Some(r @ ("as_corrector" | "as_corrected")) => format!("/v2/me/scale_teams/{r}"),
            Some(r) => return Ok(tool_err(format!("role must be as_corrector or as_corrected, not {r:?}"))),
        };
        let mut q = paging_query(&a.paging);
        if a.future_only.unwrap_or(false) {
            q.push(("filter[future]".into(), "true".into()));
        }
        self.call(&parts, Method::GET, &path, q, None).await
    }

    #[tool(description = "One evaluation (scale team) by id.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn get_scale_team(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<IdArgs>) -> Result<CallToolResult, McpError> {
        self.call(&parts, Method::GET, &format!("/v2/scale_teams/{}", a.id), Q::new(), None).await
    }

    #[tool(description = "Your evaluation slots (times you offered to evaluate).", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_my_slots(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<FutureArgs>) -> Result<CallToolResult, McpError> {
        let mut q = paging_query(&a.paging);
        if a.future_only.unwrap_or(true) {
            q.push(("filter[future]".into(), "true".into()));
        }
        q.push(("sort".into(), "begin_at".into()));
        self.call(&parts, Method::GET, "/v2/me/slots", q, None).await
    }

    #[tool(description = "Slots other students offer for a project, which you can book for your defense.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_project_slots(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ProjectArgs>) -> Result<CallToolResult, McpError> {
        let p = try_tool!(path_segment(&a.project));
        let mut q = paging_query(&a.paging);
        q.push(("sort".into(), "begin_at".into()));
        self.call(&parts, Method::GET, &format!("/v2/projects/{p}/slots"), q, None).await
    }

    #[tool(description = "A project by id or slug.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn get_project(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ProjectArgs>) -> Result<CallToolResult, McpError> {
        let p = try_tool!(path_segment(&a.project));
        self.call(&parts, Method::GET, &format!("/v2/projects/{p}"), Q::new(), None).await
    }

    #[tool(description = "Workstation login history of a user (default: you), newest first.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_locations(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<OptUserArgs>) -> Result<CallToolResult, McpError> {
        let user = try_tool!(self.user_or_me(&parts, a.user.as_deref()).await?);
        self.call(&parts, Method::GET, &format!("/v2/users/{user}/locations"), paging_query(&a.paging), None).await
    }

    #[tool(description = "Who is logged in at a campus right now (default: your campus).", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_campus_locations(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CampusArgs>) -> Result<CallToolResult, McpError> {
        let c = try_tool!(self.campus_or_primary(&parts, a.campus_id).await?);
        let mut q = paging_query(&a.paging);
        q.push(("filter[active]".into(), "true".into()));
        self.call(&parts, Method::GET, &format!("/v2/campus/{c}/locations"), q, None).await
    }

    #[tool(description = "Events at a campus (default: your campus, upcoming only).", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_campus_events(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CampusArgs>) -> Result<CallToolResult, McpError> {
        let c = try_tool!(self.campus_or_primary(&parts, a.campus_id).await?);
        let mut q = paging_query(&a.paging);
        if a.future_only.unwrap_or(true) {
            q.push(("filter[future]".into(), "true".into()));
            q.push(("sort".into(), "begin_at".into()));
        }
        self.call(&parts, Method::GET, &format!("/v2/campus/{c}/events"), q, None).await
    }

    #[tool(description = "Events you are subscribed to.", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_my_events(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<FutureArgs>) -> Result<CallToolResult, McpError> {
        let me = try_tool!(self.me(&parts).await?);
        let mut q = paging_query(&a.paging);
        if a.future_only.unwrap_or(true) {
            q.push(("filter[future]".into(), "true".into()));
        }
        self.call(&parts, Method::GET, &format!("/v2/users/{}/events", me.id), q, None).await
    }

    #[tool(description = "Exams at a campus (default: your campus, upcoming only).", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_campus_exams(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CampusArgs>) -> Result<CallToolResult, McpError> {
        let c = try_tool!(self.campus_or_primary(&parts, a.campus_id).await?);
        let mut q = paging_query(&a.paging);
        if a.future_only.unwrap_or(true) {
            q.push(("filter[future]".into(), "true".into()));
            q.push(("sort".into(), "begin_at".into()));
        }
        self.call(&parts, Method::GET, &format!("/v2/campus/{c}/exams"), q, None).await
    }

    #[tool(description = "Coalitions of a user (default: you).", annotations(read_only_hint = true, open_world_hint = true))]
    async fn list_coalitions(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<OptUserArgs>) -> Result<CallToolResult, McpError> {
        let user = try_tool!(self.user_or_me(&parts, a.user.as_deref()).await?);
        self.call(&parts, Method::GET, &format!("/v2/users/{user}/coalitions"), paging_query(&a.paging), None).await
    }

    // ----- write -----

    #[tool(description = "Offer an evaluation slot (you as evaluator). 42 requires 30 minutes to 2 weeks ahead, 15-minute granularity. Confirm the times with the user first.", annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = false, open_world_hint = true))]
    async fn create_slot(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CreateSlotArgs>) -> Result<CallToolResult, McpError> {
        let me = try_tool!(self.me(&parts).await?);
        let form = vec![
            ("slot[user_id]".to_string(), me.id.to_string()),
            ("slot[begin_at]".to_string(), a.begin_at),
            ("slot[end_at]".to_string(), a.end_at),
        ];
        self.call(&parts, Method::POST, "/v2/slots", Q::new(), Some(form)).await
    }

    #[tool(description = "Delete one of your evaluation slots. Confirm with the user first.", annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = true, open_world_hint = true))]
    async fn delete_slot(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<SlotIdArgs>) -> Result<CallToolResult, McpError> {
        self.call(&parts, Method::DELETE, &format!("/v2/slots/{}", a.slot_id), Q::new(), None).await
    }

    #[tool(description = "Subscribe yourself to an event. Confirm with the user first.", annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true, open_world_hint = true))]
    async fn subscribe_event(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<EventIdArgs>) -> Result<CallToolResult, McpError> {
        let me = try_tool!(self.me(&parts).await?);
        let form = vec![
            ("events_user[event_id]".to_string(), a.event_id.to_string()),
            ("events_user[user_id]".to_string(), me.id.to_string()),
        ];
        self.call(&parts, Method::POST, "/v2/events_users", Q::new(), Some(form)).await
    }

    #[tool(description = "Unsubscribe yourself from an event. Confirm with the user first.", annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = true, open_world_hint = true))]
    async fn unsubscribe_event(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<EventIdArgs>) -> Result<CallToolResult, McpError> {
        let me = try_tool!(self.me(&parts).await?);
        let grant = Self::grant(&parts)?;
        let q = vec![("filter[event_id]".to_string(), a.event_id.to_string())];
        let found = match self.st.call_ft(&grant, Method::GET, &format!("/v2/users/{}/events_users", me.id), &q, None).await {
            Ok(r) => r.body,
            Err(e) => return Ok(ft_err(e)),
        };
        let Some(id) = found.as_array().and_then(|a| a.first()).and_then(|eu| eu.get("id")).and_then(Value::as_u64) else {
            return Ok(tool_err(format!("you are not subscribed to event {}", a.event_id)));
        };
        self.call(&parts, Method::DELETE, &format!("/v2/events_users/{id}"), Q::new(), None).await
    }

    #[tool(description = "Register yourself for an exam. Confirm with the user first.", annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true, open_world_hint = true))]
    async fn register_exam(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ExamIdArgs>) -> Result<CallToolResult, McpError> {
        self.call(&parts, Method::POST, &format!("/v2/exams/{}/exams_users", a.exam_id), Q::new(), Some(Q::new())).await
    }

    #[tool(description = "Cancel your registration for an exam. Confirm with the user first.", annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = true, open_world_hint = true))]
    async fn unregister_exam(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ExamIdArgs>) -> Result<CallToolResult, McpError> {
        let me = try_tool!(self.me(&parts).await?);
        let grant = Self::grant(&parts)?;
        let q = vec![("filter[user_id]".to_string(), me.id.to_string())];
        let found = match self.st.call_ft(&grant, Method::GET, &format!("/v2/exams/{}/exams_users", a.exam_id), &q, None).await {
            Ok(r) => r.body,
            Err(e) => return Ok(ft_err(e)),
        };
        let Some(id) = found.as_array().and_then(|a| a.first()).and_then(|eu| eu.get("id")).and_then(Value::as_u64) else {
            return Ok(tool_err(format!("you are not registered for exam {}", a.exam_id)));
        };
        self.call(&parts, Method::DELETE, &format!("/v2/exams/{}/exams_users/{id}", a.exam_id), Q::new(), None).await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for IntraServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("ft-intra-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Tools for the 42 intra (api.intra.42.fr) as the signed-in student. \
Times from 42 are UTC. The 42 API allows 2 requests/second and 1200/hour for this whole server, \
so prefer one well-filtered call over many. Write tools (create_slot, delete_slot, subscribe_event, \
unsubscribe_event, register_exam, unregister_exam) change the real intra: confirm with the user before calling them.",
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_rejects_traversal() {
        assert!(path_segment("norminet").is_ok());
        assert!(path_segment("42cursus-libft").is_ok());
        assert!(path_segment("../me").is_err());
        assert!(path_segment("a/b").is_err());
        assert!(path_segment("a?b").is_err());
        assert!(path_segment("").is_err());
    }

    #[test]
    fn summary_keeps_core_fields() {
        let me = json!({
            "id": 1, "login": "norminet", "wallet": 5, "email": "x@y",
            "image": {"link": "https://cdn/x.jpg"},
            "cursus_users": [{"cursus": {"name": "42cursus"}, "cursus_id": 21, "level": 3.5, "grade": "Learner"}],
            "projects_users": [
                {"project": {"slug": "libft"}, "status": "finished", "final_mark": 125},
                {"project": {"slug": "minishell"}, "status": "in_progress", "final_mark": null}
            ]
        });
        let s = summarize_user(&me);
        assert_eq!(s["login"], "norminet");
        assert!(s.get("email").is_none());
        assert_eq!(s["image"], "https://cdn/x.jpg");
        assert_eq!(s["cursus"][0]["level"], 3.5);
        assert_eq!(s["projects_not_finished"].as_array().unwrap().len(), 1);
    }
}
