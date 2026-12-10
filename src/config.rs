//! Runtime configuration shared by every command.

use crate::prelude::*;

pub(crate) struct SecondOrder {
    pub(crate) store_template: String,
    pub(crate) trigger_template: String,
    pub(crate) scheme: Option<String>,
    pub(crate) wait_ms: u64,
    pub(crate) poll: usize,
}

pub(crate) struct Config {
    pub(crate) url: Url,
    pub(crate) method: String,
    pub(crate) body: Option<BodyKind>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) cookies: Vec<String>,
    pub(crate) insecure: bool,
    pub(crate) only_param: Option<String>,
    pub(crate) authorized: bool,
    pub(crate) orm_probes: bool,
    pub(crate) header_probes: bool,
    pub(crate) ai_probes: bool,
    pub(crate) so_id: bool,
    pub(crate) budget: Option<usize>,
    pub(crate) proxy: Option<String>,
    pub(crate) login_url: Option<String>,
    pub(crate) login_data: Option<String>,
    pub(crate) session_file: Option<String>,
    pub(crate) app_model: Option<String>,
    pub(crate) tamper: Vec<String>,
    pub(crate) oob_listen: Option<u16>,
    pub(crate) oob_host: Option<String>,
    pub(crate) render_cmd: Option<String>,
    pub(crate) orm_relations: Vec<RelationSpec>,
    pub(crate) orm_relation_root: Vec<String>,
    pub(crate) cross_canaries: Vec<RelationSpec>,
    pub(crate) tenant_b_headers: Vec<(String, String)>,
    pub(crate) tenant_b_cookies: Vec<String>,
    pub(crate) second_order: Option<SecondOrder>,
    pub(crate) allow_timing: bool,
    pub(crate) deep: bool,
    pub(crate) delay_ms: u64,
    pub(crate) threads: usize,
    pub(crate) repeats: usize,
    pub(crate) out: Option<String>,
    pub(crate) json_output: bool,
    pub(crate) quiet: bool,
    pub(crate) verbose: bool,
    pub(crate) color: Option<bool>,
    pub(crate) crawl: bool,
    pub(crate) crawl_depth: usize,
    pub(crate) crawl_max_pages: usize,
    pub(crate) canary_graph: bool,
    pub(crate) api_discovery: bool,
    /// Alternate trigger identity (--so-trigger-header/cookie), shared by
    /// second-order templates and the canary graph (admin trigger).
    pub(crate) trigger_headers: Vec<(String, String)>,
    pub(crate) trigger_cookies: Vec<String>,
    /// Extra named identities (--identity name=cookie), base creds stripped.
    pub(crate) identities: Vec<(String, String)>,
    pub(crate) command: CommandKind,
}
