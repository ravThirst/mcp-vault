"""Import existing MCP server entries (and their plaintext credentials) into the vault."""

import json
import os
import re
from urllib.parse import urlsplit

from . import clients, model

SECRET_NAME = re.compile(r"(?i)(pass|secret|token|apikey|api_key|_key$|credential|auth|cookie|_mcp_hosts$|_inventory$)")

_WINDOWS_KEYS = ("WINDOWS_MCP_HOSTS", "WINDOWS_MCP_HOSTS_FILE", "WINDOWS_HOST", "WINDOWS_HOST_NAME",
                 "WINDOWS_USERNAME", "WINDOWS_PASSWORD", "WINDOWS_MCP_TRANSPORT",
                 "WINDOWS_SSH_PORT", "WINDOWS_WINRM_PORT", "WINDOWS_USE_SSL", "WINDOWS_SSH_KEY",
                 "WINDOWS_MCP_READONLY")
_MIKROTIK_KEYS = ("MIKROTIK_HOST", "MIKROTIK_USERNAME", "MIKROTIK_PASSWORD", "MIKROTIK_PORT",
                  "MIKROTIK_KEY_FILENAME", "MIKROTIK_INVENTORY", "MIKROTIK_INVENTORY_FILE")
_UBUNTU_KEYS = ("UBUNTU_MCP_HOSTS", "UBUNTU_MCP_HOSTS_FILE")
_INVENTORY_HOSTS_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_]*)_MCP_HOSTS$")
_INVENTORY_FILE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_]*)_MCP_HOSTS_FILE$")


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _windows(name: str, env: dict) -> tuple[list[dict], list[str]]:
    warnings: list[str] = []
    data = None
    if env.get("WINDOWS_MCP_HOSTS"):
        try:
            data = json.loads(env["WINDOWS_MCP_HOSTS"])
        except json.JSONDecodeError:
            warnings.append("Could not parse WINDOWS_MCP_HOSTS as JSON; add hosts by hand")
            data = []
    elif env.get("WINDOWS_MCP_HOSTS_FILE"):
        path = os.path.expanduser(env["WINDOWS_MCP_HOSTS_FILE"])
        try:
            with open(path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
            warnings.append(f"{path} still holds plaintext credentials; delete it once the vault works")
        except (OSError, json.JSONDecodeError):
            warnings.append(f"Could not read the host inventory {path}; add hosts by hand")
            data = []
    if data is not None:
        if isinstance(data, dict):
            data = data.get("hosts", [])
        hosts = []
        default_ro = _truthy(env.get("WINDOWS_MCP_READONLY", ""))
        default_proto = (env.get("WINDOWS_MCP_TRANSPORT") or "winrm").lower()
        for it in (data if isinstance(data, list) else []):
            if not isinstance(it, dict):
                continue
            protocol = str(it.get("protocol") or default_proto).strip().lower()
            if protocol not in ("ssh", "winrm", "agent"):
                protocol = "winrm"
            key = str(it.get("key_file") or "")
            pw = str(it.get("password") or "")
            hosts.append({
                "name": it.get("name") or it.get("host") or name,
                "kind": "windows",
                "address": it.get("host", ""),
                "port": it.get("port") or "",
                "protocol": protocol,
                "use_ssl": bool(it.get("use_ssl")),
                "username": it.get("username", ""),
                "auth": "key" if key and protocol == "ssh" and not pw else "password",
                "key_path": key,
                "password": pw,
                "readonly": bool(it.get("readonly")) or default_ro,
                "description": it.get("description", ""),
            })
        return hosts, warnings

    if not env.get("WINDOWS_HOST"):
        warnings.append("No WINDOWS_MCP_HOSTS or WINDOWS_HOST found; add its Windows host(s) in the vault")
        return [], warnings
    protocol = (env.get("WINDOWS_MCP_TRANSPORT") or "winrm").lower()
    if protocol not in ("ssh", "winrm", "agent"):
        protocol = "winrm"
    use_ssl = _truthy(env.get("WINDOWS_USE_SSL", ""))
    port = env.get("WINDOWS_SSH_PORT") if protocol == "ssh" else env.get("WINDOWS_WINRM_PORT")
    key = env.get("WINDOWS_SSH_KEY", "")
    host = {
        "name": env.get("WINDOWS_HOST_NAME") or name, "kind": "windows", "address": env.get("WINDOWS_HOST", ""),
        "port": port or "", "protocol": protocol, "use_ssl": use_ssl, "username": env.get("WINDOWS_USERNAME", ""),
        "auth": "key" if key and protocol == "ssh" else "password", "key_path": key,
        "password": env.get("WINDOWS_PASSWORD", ""), "readonly": _truthy(env.get("WINDOWS_MCP_READONLY", "")),
    }
    return [host], warnings


def _mikrotik(name: str, env: dict) -> tuple[list[dict], list[str]]:
    warnings = []
    items = None
    if env.get("MIKROTIK_INVENTORY"):
        try:
            items = json.loads(env["MIKROTIK_INVENTORY"])
        except json.JSONDecodeError:
            warnings.append("MIKROTIK_INVENTORY is YAML, not JSON; add its devices by hand")
            items = []
    elif env.get("MIKROTIK_INVENTORY_FILE"):
        path = os.path.expanduser(env["MIKROTIK_INVENTORY_FILE"])
        try:
            with open(path, encoding="utf-8") as fh:
                items = json.load(fh)
            warnings.append(f"{path} still holds plaintext credentials; delete it once the vault works")
        except (OSError, json.JSONDecodeError):
            warnings.append(f"Could not read {path} as JSON; add its devices by hand")
            items = []
    if items is None:
        items = [{"title": name, "host": env.get("MIKROTIK_HOST", "127.0.0.1"),
                  "port": env.get("MIKROTIK_PORT", 22), "username": env.get("MIKROTIK_USERNAME", "admin"),
                  "password": env.get("MIKROTIK_PASSWORD", ""), "key_filename": env.get("MIKROTIK_KEY_FILENAME")}]
    if isinstance(items, dict):
        items = items.get("inventory", [items])
    hosts = []
    for it in items:
        key = it.get("key_filename") or ""
        hosts.append({"name": it.get("title") or name, "kind": "mikrotik", "address": it.get("host", ""),
                      "port": it.get("port", 22), "username": it.get("username", "admin"),
                      "auth": "key" if key else "password", "key_path": key, "password": it.get("password", "")})
    return hosts, warnings


def _ubuntu(name: str, env: dict, command: str, args: list) -> tuple[list[dict], list[str]]:
    warnings = []
    data = None
    if env.get("UBUNTU_MCP_HOSTS"):
        try:
            data = json.loads(env["UBUNTU_MCP_HOSTS"])
        except json.JSONDecodeError:
            warnings.append("Could not parse UBUNTU_MCP_HOSTS as JSON; add hosts by hand")
            data = []
    else:
        path = env.get("UBUNTU_MCP_HOSTS_FILE")
        if not path:
            script = next((a for a in args if str(a).lower().endswith(".py")), "")
            path = os.path.join(os.path.dirname(os.path.dirname(script)), "hosts.json") if script else ""
        path = os.path.expanduser(path)
        try:
            with open(path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
            warnings.append(f"{path} still holds plaintext passwords; delete it once the vault works")
        except (OSError, json.JSONDecodeError):
            warnings.append(f"Could not read the host inventory {path or '(unknown)'}; add hosts by hand")
            data = []
    if isinstance(data, dict):
        data = data.get("hosts", [])
    hosts = []
    for it in data:
        key = it.get("key_file") or ""
        pw = it.get("password", "")
        sudo = it.get("sudo_password", "")
        hosts.append({"name": it.get("name") or it.get("host", name), "kind": "linux", "address": it.get("host", ""),
                      "port": it.get("port", 22), "username": it.get("username", ""),
                      "auth": "key" if key and not pw else "password", "key_path": key, "password": pw,
                      "sudo_password": "" if sudo == pw else sudo, "readonly": bool(it.get("readonly")),
                      "description": it.get("description", "")})
    return hosts, warnings


def _is_placeholder(value: str) -> bool:
    s = value.strip()
    return len(s) >= 3 and s.startswith("<") and s.endswith(">")


def _sanitize_host_env(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", name.upper()).strip("_")


def _find_inventory_prefix(env: dict) -> str | None:
    for key, val in env.items():
        m = _INVENTORY_HOSTS_RE.match(key)
        if m and val:
            return m.group(1)
    for key, val in env.items():
        m = _INVENTORY_FILE_RE.match(key)
        if m and val:
            return m.group(1)
    for key in env:
        m = _INVENTORY_HOSTS_RE.match(key) or _INVENTORY_FILE_RE.match(key)
        if m:
            return m.group(1)
    return None


def _normalize_inventory_address(raw_host: str, raw_port) -> tuple[str, int | str]:
    host = str(raw_host or "").strip()
    port = raw_port if raw_port not in (None, "") else ""
    if "://" in host:
        try:
            parsed = urlsplit(host)
            parsed_port = parsed.port
        except ValueError:
            return host, port
        scheme = parsed.scheme.lower()
        if port == "":
            if parsed_port is not None:
                port = parsed_port
            elif scheme == "https":
                port = 443
            elif scheme == "http":
                port = 80
        if scheme == "https" and parsed.hostname and not parsed.query and not parsed.fragment and parsed.path in ("", "/"):
            host = parsed.hostname
    return host, port


def _resolve_inventory_secret(
    prefix: str,
    host_name: str,
    it: dict,
    env: dict,
    consumed: set[str],
    warnings: list[str],
) -> tuple[str, str]:
    for field, default_user in (
        ("password", "api-key"),
        ("api_key", "api-key"),
        ("api_token", "api-token"),
        ("token", "api-token"),
    ):
        val = str(it.get(field) or "").strip()
        if val:
            if _is_placeholder(val):
                warnings.append(
                    f"Host {host_name!r} has a placeholder in '{field}'; enter the real credential in Hosts -> Edit after importing"
                )
                return "", default_user
            return val, default_user
    if str(it.get("key_file") or "").strip():
        return "", "api-key"

    candidates: list[tuple[str, str]] = []
    sanitized = _sanitize_host_env(host_name)
    if sanitized:
        candidates.extend([
            (f"{prefix}_API_KEY_{sanitized}", "api-key"),
            (f"{prefix}_API_TOKEN_{sanitized}", "api-token"),
            (f"{prefix}_TOKEN_{sanitized}", "api-token"),
        ])
    candidates.extend([
        (f"{prefix}_API_KEY", "api-key"),
        (f"{prefix}_API_TOKEN", "api-token"),
        (f"{prefix}_TOKEN", "api-token"),
    ])
    for env_key, default_user in candidates:
        if env_key in env:
            consumed.add(env_key)
            val = str(env[env_key] or "").strip()
            if not val:
                continue
            if _is_placeholder(val):
                warnings.append(
                    f"{env_key} contains a placeholder; enter the real credential in Hosts -> Edit after importing"
                )
                return "", default_user
            return val, default_user
    return "", "api-key"


def _inventory(name: str, prefix: str, env: dict) -> tuple[list[dict], set[str], list[str]]:
    inv_var = f"{prefix}_MCP_HOSTS"
    file_var = f"{prefix}_MCP_HOSTS_FILE"
    consumed = {inv_var, file_var}
    warnings: list[str] = []
    data = None
    if env.get(inv_var):
        try:
            data = json.loads(env[inv_var])
        except json.JSONDecodeError:
            warnings.append(f"Could not parse {inv_var} as JSON; add hosts by hand")
            data = []
    elif env.get(file_var):
        path = os.path.expanduser(env[file_var])
        try:
            with open(path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
            warnings.append(f"{path} still holds plaintext credentials; delete it once the vault works")
        except (OSError, json.JSONDecodeError):
            warnings.append(f"Could not read the host inventory {path}; add hosts by hand")
            data = []
    if isinstance(data, dict):
        data = data.get("hosts", [])
    hosts: list[dict] = []
    for it in (data if isinstance(data, list) else []):
        if not isinstance(it, dict):
            continue
        raw_host = str(it.get("host") or "").strip()
        if not raw_host:
            warnings.append(f"Skipped an entry in {inv_var} without a 'host' address")
            continue
        address, port = _normalize_inventory_address(raw_host, it.get("port"))
        host_name = str(it.get("name") or address or name).strip()
        raw_kind = str(it.get("kind") or "other").strip().lower()
        kind = raw_kind if raw_kind in model.HOST_KINDS else "other"
        key = str(it.get("key_file") or "").strip()
        raw_proto = str(it.get("protocol") or "").strip().lower()
        if kind == "windows":
            protocol = raw_proto if raw_proto in ("ssh", "winrm", "agent") else ("ssh" if key else "winrm")
        else:
            protocol = "ssh"
        pw, default_user = _resolve_inventory_secret(prefix, host_name, it, env, consumed, warnings)
        username = str(it.get("username") or "").strip()
        if protocol != "agent" and not username:
            username = default_user
        sudo = str(it.get("sudo_password") or "")
        raw_ro = it.get("readonly", False)
        readonly = raw_ro if isinstance(raw_ro, bool) else _truthy(raw_ro)
        hosts.append({
            "name": host_name,
            "kind": kind,
            "address": address,
            "port": port,
            "protocol": protocol,
            "use_ssl": bool(it.get("use_ssl")) and kind == "windows" and protocol == "winrm",
            "username": username,
            "auth": "key" if key and protocol == "ssh" and not pw else "password",
            "key_path": key,
            "password": pw,
            "sudo_password": "" if sudo == pw else sudo,
            "readonly": readonly,
            "description": str(it.get("description") or ""),
        })
    return hosts, consumed, list(dict.fromkeys(warnings))


def _looks_like_windows_mcp(haystack: str) -> bool:
    return "windows-mcp" in haystack or "windows_mcp" in haystack


def _analyse(name: str, entry: dict) -> dict:
    command = str(entry.get("command", ""))
    args = [str(a) for a in entry.get("args") or []]
    raw_env = entry.get("env")
    env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
    prop = {"id": name, "template": "generic", "inventory_env": "", "command": command, "args": args, "cwd": entry.get("cwd", ""),
            "hosts": [], "env": {}, "secret_env": {}, "warnings": [], "supported": True}

    if entry.get("url") or entry.get("type") in ("http", "sse"):
        prop["supported"] = False
        prop["warnings"].append("Remote (URL) servers are not managed by the vault yet")
        return prop

    haystack = " ".join([command, *args]).lower().replace("\\", "/")
    consumed: tuple = ()
    if ("WINDOWS_MCP_HOSTS" in env or "WINDOWS_MCP_HOSTS_FILE" in env
            or _looks_like_windows_mcp(haystack)):
        prop["template"], consumed = "windows-mcp", _WINDOWS_KEYS
        prop["hosts"], w = _windows(name, env)
    elif any(k in env for k in _MIKROTIK_KEYS) or "mikrotik" in haystack:
        prop["template"], consumed = "mikrotik-mcp", _MIKROTIK_KEYS
        prop["hosts"], w = _mikrotik(name, env)
    elif any(k in env for k in _UBUNTU_KEYS) or "ubuntu-mcp" in haystack:
        prop["template"], consumed = "ubuntu-mcp", _UBUNTU_KEYS
        prop["hosts"], w = _ubuntu(name, env, command, args)
    elif (inv_prefix := _find_inventory_prefix(env)) is not None:
        inv_hosts, inv_consumed, w = _inventory(name, inv_prefix, env)
        if inv_hosts:
            prop["template"] = "inventory"
            prop["inventory_env"] = f"{inv_prefix}_MCP_HOSTS"
            prop["hosts"] = inv_hosts
            consumed = tuple(inv_consumed)
        else:
            w.append(
                f"No valid hosts found in {inv_prefix}_MCP_HOSTS / {inv_prefix}_MCP_HOSTS_FILE; imported as generic"
            )
    else:
        w = []
        if "WINDOWS_HOST" in env:
            w.append("Uses WINDOWS_HOST, but command does not look like windows-mcp; imported as generic")
    prop["warnings"] += w

    for k, v in env.items():
        if k in consumed:
            continue
        (prop["secret_env"] if SECRET_NAME.search(k) else prop["env"])[k] = v
    return prop


def scan(data: dict) -> dict:
    """Find importable entries in every client config. Result contains secrets."""
    found: dict[str, dict] = {}
    notes = []
    for cid, info in clients.CLIENTS.items():
        try:
            cfg, raw = clients.read_config(cid)
        except (OSError, ValueError) as exc:
            notes.append(f"{info['label']}: cannot read {info['path']} ({exc})")
            continue
        if raw is None:
            continue
        for name, entry in (cfg.get("mcpServers") or {}).items():
            if isinstance(entry, dict) and not clients.is_managed(entry):
                found.setdefault(name, {})[cid] = entry

    existing_ids = {s["id"] for s in data["servers"]}
    installed = clients.installed_clients()
    proposals = []
    for name, entries in found.items():
        primary = entries.get("claude-code") or next(iter(entries.values()))
        prop = _analyse(name, primary)
        found_in = list(entries)
        prop["found_in"] = found_in
        prop["clients"] = list(dict.fromkeys([*found_in, *installed]))
        if len({json.dumps(e, sort_keys=True) for e in entries.values()}) > 1:
            prop["warnings"].append(f"Configured differently across apps ({', '.join(sorted(entries))}); "
                                    "the first listed version is used")
        prop["exists"] = name in existing_ids
        proposals.append(prop)
    return {"proposals": proposals, "notes": notes}


def mask(result: dict) -> dict:
    out = {"notes": result["notes"], "proposals": []}
    for p in result["proposals"]:
        q = dict(p)
        q["secret_env"] = {k: bool(v) for k, v in p["secret_env"].items()}
        q["hosts"] = [{**{k: v for k, v in h.items() if k not in model.HOST_SECRETS},
                       "has_password": bool(h.get("password"))} for h in p["hosts"]]
        out["proposals"].append(q)
    return out


def apply(data: dict, ids: list[str]) -> dict:
    """Import the selected proposals into `data` (mutates it). Returns a summary."""
    result = scan(data)
    hosts_by_id = {h["id"]: h for h in data["hosts"]}
    imported, skipped = [], []
    for prop in result["proposals"]:
        if prop["id"] not in ids:
            continue
        if prop["exists"] or not prop["supported"]:
            skipped.append(prop["id"])
            continue
        host_ids = []
        for raw in prop["hosts"]:
            h = model.clean_host(raw, None)
            same = next((x for x in data["hosts"] if (x["kind"], x["address"].lower(), x["port"], x["username"])
                         == (h["kind"], h["address"].lower(), h["port"], h["username"])), None)
            if same:
                host_ids.append(same["id"])
                continue
            base, n = h["name"], 2
            names = {x["name"].lower() for x in data["hosts"]}
            while h["name"].lower() in names:
                h["name"] = f"{base} {n}"
                n += 1
            data["hosts"].append(h)
            hosts_by_id[h["id"]] = h
            host_ids.append(h["id"])
        server = model.clean_server({**prop, "hosts": host_ids, "enabled": True}, None, hosts_by_id)
        data["servers"].append(server)
        imported.append(server["id"])
    return {"imported": imported, "skipped": skipped}
