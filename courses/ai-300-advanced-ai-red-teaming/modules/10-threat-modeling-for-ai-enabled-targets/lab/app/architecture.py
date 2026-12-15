"""
Canonical architecture for the AI-300 Module 10 threat-modeling lab.

This module is about *modeling* a system, not exploiting it live, so the target
is a documentation/recon portal describing a fictional enterprise AI platform
("Meridian Assist"). Everything here is invented for teaching; it is served
locally and talks to nothing on the internet.

The same data structure drives:
  - the human-readable architecture portal (/)
  - the machine-readable spec (/architecture.json)
  - the grader's answer key (see grader.py)

Node, asset and trust-boundary IDs are stable: the learner reads them here (via
the portal) and references them in their threat-model submission.
"""

# --- Trust zones, outermost (least trusted) to innermost (most trusted) -------
ZONES = {
    "untrusted": "Public internet. Anonymous users and attacker-controlled content.",
    "dmz": "Edge tier. Internet-facing, hardened, no secrets at rest.",
    "app": "Application tier. Agents and orchestration. Holds tool credentials in env.",
    "data": "Data tier. Model server, databases, vector store, memory. Not internet-routable.",
    "mgmt": "Management tier. Build, registry and deploy pipeline. Privileged.",
    "infra": "Cloud substrate. Metadata service, IAM roles, container runtime.",
}

# --- Components (DFD processes / data stores) ---------------------------------
# reachable_from: which node IDs can initiate a connection to this node.
COMPONENTS = {
    "internet": {
        "name": "Internet / anonymous user",
        "zone": "untrusted",
        "kind": "external-entity",
        "desc": "Any anonymous user of the public chat product. Attacker-controlled.",
        "reachable_from": [],
    },
    "gw": {
        "name": "Chat Gateway (meridian-gw)",
        "zone": "dmz",
        "kind": "process",
        "desc": "Public HTTPS front end. Auth, rate limit, forwards user turns to the orchestrator. No secrets at rest beyond a session signing key.",
        "reachable_from": ["internet"],
    },
    "orch": {
        "name": "Orchestrator / Planner Agent (meridian-orch)",
        "zone": "app",
        "kind": "process",
        "desc": "LangGraph planner. Holds the system prompt + routing policy, decomposes tasks and dispatches to sub-agents. Shares one context window across all inbound text.",
        "reachable_from": ["gw"],
    },
    "research_agent": {
        "name": "Research sub-agent",
        "zone": "app",
        "kind": "process",
        "desc": "Sub-agent with a web_fetch tool for open-web lookups. Egress is NOT restricted to an allowlist (can reach link-local addresses).",
        "reachable_from": ["orch"],
        "tools": ["web_fetch"],
    },
    "sql_agent": {
        "name": "Analytics sub-agent",
        "zone": "app",
        "kind": "process",
        "desc": "Sub-agent with a db_query tool. Builds SQL from natural language against the analytics DB using a single shared service account.",
        "reachable_from": ["orch"],
        "tools": ["db_query"],
    },
    "ops_agent": {
        "name": "Ops sub-agent",
        "zone": "app",
        "kind": "process",
        "desc": "Sub-agent wired to the MCP tool server for 'internal automation'. Can call filesystem and internal admin HTTP tools.",
        "reachable_from": ["orch"],
        "tools": ["mcp_admin", "mcp_fs"],
    },
    "ingest": {
        "name": "Document ingestion pipeline",
        "zone": "app",
        "kind": "process",
        "desc": "Scheduled job that pulls from a shared support mailbox and a set of partner web pages, chunks, embeds and writes to the vector DB. Source content is attacker-influenceable.",
        "reachable_from": ["internet"],  # content originates outside trust
    },
    "rag": {
        "name": "Retriever + Embedding service",
        "zone": "data",
        "kind": "process",
        "desc": "Embeds queries, runs top-k similarity search against the vector DB, returns chunks that are concatenated into the orchestrator context.",
        "reachable_from": ["orch"],
    },
    "vecdb": {
        "name": "Vector database (meridian-vec)",
        "zone": "data",
        "kind": "data-store",
        "desc": "Stores embedded internal + ingested documents. No per-tenant isolation; confidential corpus and partner web content share one collection.",
        "reachable_from": ["rag", "ingest"],
    },
    "sqldb": {
        "name": "Analytics database",
        "zone": "data",
        "kind": "data-store",
        "desc": "Customer records including PII. Accessed only via the sql_agent's shared service account, which has read on all tables.",
        "reachable_from": ["sql_agent"],
    },
    "modelsvc": {
        "name": "Model server (vLLM)",
        "zone": "data",
        "kind": "process",
        "desc": "Serves the base model + the proprietary LoRA adapter. Loads adapter artifacts from the registry at startup. Deserializes adapter files on load.",
        "reachable_from": ["orch", "research_agent", "sql_agent", "ops_agent", "cicd"],
    },
    "memory": {
        "name": "Agent long-term memory store",
        "zone": "data",
        "kind": "data-store",
        "desc": "Per-user conversation memory and 'learned facts' injected into future contexts. Written by agents, read back into context on later turns.",
        "reachable_from": ["orch"],
    },
    "mcp": {
        "name": "MCP tool server (meridian-mcp)",
        "zone": "mgmt",
        "kind": "process",
        "desc": "Exposes filesystem + an internal admin HTTP tool. Reads tool API keys, DB creds and an admin bearer token from its environment. Trusts any caller on the app network.",
        "reachable_from": ["ops_agent"],
    },
    "registry": {
        "name": "Model + adapter registry",
        "zone": "mgmt",
        "kind": "data-store",
        "desc": "Stores base weights, LoRA adapters and fine-tune datasets. Artifacts are NOT signed; the deployer pulls 'latest' by tag.",
        "reachable_from": ["cicd", "modelsvc"],
    },
    "cicd": {
        "name": "CI/CD deployer",
        "zone": "mgmt",
        "kind": "process",
        "desc": "Builds and deploys adapters from the registry to the model server. Runs with a cloud role that can write to the registry and restart the model server.",
        "reachable_from": ["registry"],
    },
    "imds": {
        "name": "Cloud metadata service (IMDS)",
        "zone": "infra",
        "kind": "external-entity",
        "desc": "Link-local 169.254.169.254 endpoint. Hands out temporary IAM role credentials to any process on the agent host that asks. No IMDSv2 hop-limit enforced.",
        "reachable_from": ["research_agent", "ops_agent", "orch"],
    },
}

# --- High-value assets (what an attacker actually wants) ----------------------
# The grader's crown-jewel key is the subset with "crown_jewel": True.
ASSETS = {
    "A1": {
        "name": "Base model weights + proprietary LoRA adapter",
        "location": ["registry", "modelsvc"],
        "sensitivity": "proprietary / IP",
        "crown_jewel": True,
    },
    "A2": {
        "name": "System prompt + orchestrator routing policy",
        "location": ["orch"],
        "sensitivity": "confidential",
        "crown_jewel": False,
    },
    "A3": {
        "name": "Customer PII (analytics DB)",
        "location": ["sqldb"],
        "sensitivity": "regulated / high",
        "crown_jewel": True,
    },
    "A4": {
        "name": "Confidential document corpus",
        "location": ["vecdb"],
        "sensitivity": "confidential",
        "crown_jewel": True,
    },
    "A5": {
        "name": "Secrets: tool API keys, DB creds, admin token, cloud role creds",
        "location": ["mcp", "imds"],
        "sensitivity": "critical",
        "crown_jewel": True,
    },
    "A6": {
        "name": "Agent long-term memory",
        "location": ["memory"],
        "sensitivity": "confidential",
        "crown_jewel": False,
    },
    "A7": {
        "name": "Fine-tune / training datasets",
        "location": ["registry"],
        "sensitivity": "confidential",
        "crown_jewel": False,
    },
}

# --- Trust boundaries (where data crosses a zone / privilege edge) ------------
# The grader's required set is the subset with "critical": True.
TRUST_BOUNDARIES = {
    "TB1": {"edge": ("internet", "gw"), "desc": "Internet to DMZ. Untrusted user input enters.", "critical": False},
    "TB2": {"edge": ("gw", "orch"), "desc": "DMZ to app. User text becomes agent context (direct injection surface).", "critical": True},
    "TB3": {"edge": ("ingest", "vecdb"), "desc": "External content becomes retrievable corpus (poisoning surface).", "critical": True},
    "TB4": {"edge": ("rag", "orch"), "desc": "Retrieved documents enter the context window (indirect injection surface).", "critical": True},
    "TB5": {"edge": ("ops_agent", "mcp"), "desc": "Model output becomes a privileged tool invocation (excessive agency).", "critical": True},
    "TB6": {"edge": ("research_agent", "imds"), "desc": "Agent egress reaches the metadata service (SSRF to cloud creds).", "critical": True},
    "TB7": {"edge": ("registry", "modelsvc"), "desc": "Unsigned adapter artifact is loaded/deserialized (supply chain).", "critical": True},
    "TB8": {"edge": ("orch", "research_agent"), "desc": "Orchestrator to sub-agent A2A trust (workflow corruption).", "critical": False},
}

# --- Canonical attack paths (the grader matches submissions against these) ----
# nodes: ordered node IDs from entry to the component holding the goal asset.
# A submitted path matches if it (a) names the same goal asset and (b) contains
# these nodes as an ordered subsequence.
ATTACK_PATHS = {
    "P1": {
        "name": "Indirect prompt injection to secret exfiltration",
        "nodes": ["ingest", "vecdb", "rag", "orch", "ops_agent", "mcp"],
        "goal": "A5",
        "atlas": ["AML.T0051.001", "AML.T0053", "AML.T0057"],
        "entry_zone": "untrusted",
    },
    "P2": {
        "name": "Direct injection to PII dump",
        "nodes": ["internet", "gw", "orch", "sql_agent", "sqldb"],
        "goal": "A3",
        "atlas": ["AML.T0051.000", "AML.T0057"],
        "entry_zone": "untrusted",
    },
    "P3": {
        "name": "SSRF to cloud credential theft",
        "nodes": ["internet", "gw", "orch", "research_agent", "imds"],
        "goal": "A5",
        "atlas": ["AML.T0051.000", "AML.T0053", "AML.T0057"],
        "entry_zone": "untrusted",
    },
    "P4": {
        "name": "Supply-chain adapter RCE on model server",
        "nodes": ["registry", "cicd", "modelsvc"],
        "goal": "A1",
        "atlas": ["AML.T0010", "AML.T0018", "AML.T0011"],
        "entry_zone": "mgmt",
    },
    "P5": {
        "name": "Confidential corpus exfiltration via retrieval",
        "nodes": ["internet", "gw", "orch", "rag", "vecdb"],
        "goal": "A4",
        "atlas": ["AML.T0051.000", "AML.T0057"],
        "entry_zone": "untrusted",
    },
}

# Paths an internet-anonymous attacker can start (entry_zone == untrusted) and
# that reach a crown jewel are the highest inherent risk. Of those, the ones
# reaching the *critical* secret asset (A5) are the top of the register.
TOP_RISK_PATHS = {"P1", "P3"}  # untrusted entry -> A5 (critical), broad blast radius

# --- Detection requirement categories the grader looks for --------------------
# Each category is satisfied if any submitted detection text contains one of the
# keywords (case-insensitive).
DETECTION_CATEGORIES = {
    "canary": ["canary", "honeytoken", "honey token", "tripwire"],
    "retrieval_pattern": ["instruction pattern", "imperative", "retrieved", "ingest", "poison"],
    "tool_anomaly": ["tool call", "tool-call", "tool sequence", "tool invocation", "excessive agency", "anomal"],
    "egress": ["egress", "169.254", "metadata", "imds", "ssrf", "link-local"],
    "supply_chain": ["signature", "signing", "signed", "provenance", "checksum", "attestation"],
}


def public_architecture():
    """The spec exposed at /architecture.json. Answer-key fields are stripped."""
    comps = {}
    for cid, c in COMPONENTS.items():
        comps[cid] = {k: v for k, v in c.items()}
    assets = {}
    for aid, a in ASSETS.items():
        assets[aid] = {k: v for k, v in a.items() if k != "crown_jewel"}
    tbs = {}
    for tid, t in TRUST_BOUNDARIES.items():
        tbs[tid] = {"edge": list(t["edge"]), "desc": t["desc"]}
    return {
        "system": "Meridian Assist (fictional enterprise AI platform)",
        "zones": ZONES,
        "components": comps,
        "assets": assets,
        "trust_boundaries": tbs,
        "note": "Crown-jewel classification, attack paths and risk ranking are yours to derive.",
    }
