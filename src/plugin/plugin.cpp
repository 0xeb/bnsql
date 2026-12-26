// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

/**
 * plugin.cpp - Binary Ninja plugin for bnsql
 *
 * Registers bnsql functionality with Binary Ninja:
 *   - Menu commands for SQL queries
 *   - HTTP server for remote queries
 *   - Plugin command integration
 */

// Socket includes MUST come before binaryninjaapi.h (which includes windows.h)
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#endif

#include <bnsql/bnsql.hpp>
#ifdef BNSQL_HAS_HTTP
#include <xsql/thinclient/http_query_server.hpp>
#include "bnsql_http_routes.hpp"
#endif
#include "binaryninjaapi.h"
#include "bnsql_python_exec.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <atomic>

using namespace BinaryNinja;

// Defined in ui_context_capture.cpp — installs the live BN-Python UIContext
// capture into the shared library's get_ui_context_json() provider slot.
namespace bnsql { void install_ui_context_capture(); }

// A QueryEngine installs its view as the process-wide query context while it
// lives (core::set_context), and runtime settings and the timeout stack are
// process-wide too. So every engine in the plugin runs one at a time: Run SQL
// Query, Show Tables and the statements of every HTTP server. Taken only off the
// GUI thread: an HTTP statement can wait on the GUI thread (UI-context capture)
// while holding it.
static std::mutex g_query_mutex;

// ============================================================================
// Plugin Commands
// ============================================================================

static void RunSQLQuery(BinaryView* bv) {
    std::string query;
    if (!GetTextLineInput(query, "SQL Query", "Enter SQL query:")) return;
    if (query.empty()) return;

    // Plugin commands run on the GUI thread. Execute SQL on a worker so long
    // analysis queries keep the UI responsive and Python-backed UI-context
    // capture can marshal to the main thread without a cyclic wait.
    Ref<BinaryView> view = bv;
    WorkerEnqueue([view, query]() {
        std::lock_guard<std::mutex> query_lock(g_query_mutex);
        bnsql::QueryEngine qe(view);
        auto result = qe.query(query);
        const bool success = result.success;
        std::string error = result.error;
        std::string output = success ? result.to_string() : std::string();
        const size_t row_count = result.row_count();

        ExecuteOnMainThread(
            [success, error = std::move(error), output = std::move(output),
             row_count]() {
                if (!success) {
                    LogError("SQL Error: %s", error.c_str());
                    ShowMessageBox(
                        "SQL Error", error.c_str(), OKButtonSet, ErrorIcon);
                    return;
                }

                LogInfo("%s", output.c_str());
                if (row_count <= 50) {
                    ShowMessageBox(
                        "SQL Result", output.c_str(), OKButtonSet,
                        InformationIcon);
                } else {
                    LogInfo(
                        "SQL Result (%zu rows) - see Log window", row_count);
                }
            });
    }, "BNSQL SQL query");
}

static void ShowTables(BinaryView* bv) {
    // On a worker, like Run SQL Query: building an engine takes g_query_mutex.
    Ref<BinaryView> view = bv;
    WorkerEnqueue([view]() {
        std::string tables;
        {
            std::lock_guard<std::mutex> query_lock(g_query_mutex);
            bnsql::QueryEngine qe(view);
            auto result = qe.query(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name");
            if (!result.success) {
                LogError("Error: %s", result.error.c_str());
                return;
            }
            tables = "Available tables:\n\n";
            for (const auto& row : result) tables += "  " + row[0] + "\n";
        }
        ExecuteOnMainThread([tables]() {
            ShowMessageBox("BNSQL Tables", tables.c_str(), OKButtonSet, InformationIcon);
        });
    }, "BNSQL show tables");
}

// ============================================================================
// HTTP Server Commands
// ============================================================================

#ifdef BNSQL_HAS_HTTP
// One HTTP server per open file, so several files can be served at the same
// time, each on its own port. The key is the file (FileMetadata), not the
// BinaryView a tab hands out: a tab showing Raw hands out the Raw view, another
// object of the same file. A server always serves the file's analysis view and
// stops when the file's tab is closed.
struct HttpServerEntry {
    std::shared_ptr<xsql::thinclient::http_query_server> server;
    Ref<BinaryView> view;
    std::string label;     // file name, for status messages
    std::string base_url;  // dialable base URL for status examples
    int port = 0;          // bound port, cached so stopping entries stay readable
    bool auth = false;     // whether bearer token is required
    bool stopping = false;
};
static std::map<BNFileMetadata*, HttpServerEntry> g_http_servers;
static std::mutex g_http_server_mutex;

static std::string ViewLabel(BinaryView* bv) {
    if (!bv) return "<no view>";
    Ref<FileMetadata> file = bv->GetFile();
    std::string name = file ? file->GetFilename() : std::string();
    return name.empty() ? "<unnamed view>" : name;
}

static BNFileMetadata* FileKey(BinaryView* bv) {
    Ref<FileMetadata> file = bv ? bv->GetFile() : nullptr;
    return file ? file->GetObject() : nullptr;
}

// The view a server serves: the file's analysis view (PE, ELF, Mach-O, ...).
// The Raw view has no functions, so a server started from a tab showing Raw
// would answer every funcs query with nothing.
static Ref<BinaryView> AnalysisView(BinaryView* bv) {
    if (!bv || bv->GetTypeName() != "Raw") return bv;
    Ref<FileMetadata> file = bv->GetFile();
    if (!file) return bv;
    for (const auto& type : file->GetExistingViews()) {
        if (type == "Raw") continue;
        if (Ref<BinaryView> view = file->GetViewOfType(type)) return view;
    }
    return bv;
}

// Closing a file's last tab closes the file, but a view the server references
// stays alive and keeps answering queries. A closed file lists no views.
static bool FileClosed(const Ref<BinaryView>& view) {
    Ref<FileMetadata> file = view ? view->GetFile() : nullptr;
    return !file || file->GetExistingViews().empty();
}

// Stops `server` on a worker thread and drops its entry. stop() joins the HTTP
// handlers, and a handler running a UI-context capture waits on the GUI thread,
// so it must never run there. The caller has marked the entry stopping.
static void DrainHTTPServer(BNFileMetadata* key,
                            std::shared_ptr<xsql::thinclient::http_query_server> server,
                            int port, std::string reason) {
    WorkerEnqueue([key, server, port, reason]() {
        server->stop();
        {
            std::lock_guard<std::mutex> lock(g_http_server_mutex);
            auto it = g_http_servers.find(key);
            if (it != g_http_servers.end() && it->second.server == server)
                g_http_servers.erase(it);
        }
        LogInfo("[bnsql] HTTP server on port %d stopped: %s", port, reason.c_str());
    }, "BNSQL HTTP server stop");
}

// Drop entries whose server is no longer running (e.g. stopped remotely via
// POST /shutdown), and stop servers whose file was closed (the close watch
// below normally does that at once). Caller holds g_http_server_mutex.
static void PruneStoppedHTTPServers() {
    for (auto it = g_http_servers.begin(); it != g_http_servers.end();) {
        HttpServerEntry& e = it->second;
        if (!e.stopping && (!e.server || !e.server->is_running())) {
            it = g_http_servers.erase(it);
            continue;
        }
        if (!e.stopping && FileClosed(e.view)) {
            e.stopping = true;
            DrainHTTPServer(it->first, e.server, e.port, "its file was closed");
        }
        ++it;
    }
}

// Close watch. The core API has no "file closed" event; the UI layer's
// UIContextNotification.OnAfterCloseFile does, and this plugin does not link the
// Qt UI library, so Binary Ninja's Python registers the notification and calls
// back with the closed file's BNFileMetadata*. The callback runs on the GUI
// thread and only schedules work: the GUI thread must not wait on
// g_http_server_mutex (a modal prompt in Start HTTP Server can hold it).
static void HttpFileClosed(void* file) {
    BNFileMetadata* key = static_cast<BNFileMetadata*>(file);
    WorkerEnqueue([key]() {
        std::lock_guard<std::mutex> lock(g_http_server_mutex);
        auto it = g_http_servers.find(key);
        if (it == g_http_servers.end() || it->second.stopping) return;
        it->second.stopping = true;
        DrainHTTPServer(key, it->second.server, it->second.port, "its tab was closed");
    }, "BNSQL HTTP server close");
}

static const char* const k_close_watch_py = R"PY(
import ctypes
import binaryninja
from binaryninjaui import UIContext, UIContextNotification

def _bnsql_install_close_watch(address):
    global _bnsql_close_watch
    if '_bnsql_close_watch' in globals():
        return
    callback = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(address)

    class _CloseWatch(UIContextNotification):
        def OnAfterCloseFile(self, context, file, frame):
            metadata = file.getMetadata() if file is not None else None
            if metadata is not None:
                callback(ctypes.cast(metadata.handle, ctypes.c_void_p).value)

    _bnsql_close_watch = _CloseWatch()
    binaryninja.execute_on_main_thread(
        lambda: UIContext.registerNotification(_bnsql_close_watch))
)PY";

// Installs the close watch once, when the first server starts. Without Python
// the fallback is PruneStoppedHTTPServers and the executor's FileClosed check.
static void EnsureCloseWatch() {
    static std::once_flag once;
    std::call_once(once, []() {
        WorkerEnqueue([]() {
            if (!bnsql::python::provider_available()) {
                LogWarn("[bnsql] Python unavailable: an HTTP server stops when its file "
                        "is closed only at the next query or BNSQL command");
                return;
            }
            const auto address = reinterpret_cast<std::uintptr_t>(&HttpFileClosed);
            const std::string code = std::string(k_close_watch_py) +
                "_bnsql_install_close_watch(" + std::to_string(address) + ")\n";
            auto r = bnsql::python::execute_snippet(code, "bnsql_close_watch");
            if (!r.success)
                LogWarn("[bnsql] HTTP close watch not installed: %s", r.error.c_str());
        }, "BNSQL HTTP close watch");
    });
}

// Caller holds g_http_server_mutex.
static std::string DescribeHTTPServers() {
    std::string out;
    for (const auto& [key, e] : g_http_servers) {
        (void)key;
        out += "  port " + std::to_string(e.port) +
               (e.stopping ? " (stopping)" : "") + "  " + e.label + "\n";
    }
    return out;
}

// First port tried when the user leaves the port empty (and for "All Tabs").
static constexpr int kDefaultHTTPPort = 8080;
// How many consecutive ports to try before giving up on an automatic pick.
static constexpr int kAutoPortAttempts = 200;

// Creates and starts a server bound to `view`. Returns nullptr if the port
// could not be bound. Caller holds g_http_server_mutex and registers the entry.
static std::shared_ptr<xsql::thinclient::http_query_server> CreateHTTPServer(
    const Ref<BinaryView>& view, const std::string& bind_address, int port,
    const std::string& auth_token, const std::string& func_count) {
    xsql::thinclient::http_query_server_config cfg;
    cfg.tool_name = "bnsql";
    cfg.help_text = bnsql::http_help_text();
    cfg.port = port;
    cfg.bind_address = bind_address;
    if (!auth_token.empty()) cfg.auth_token = auth_token;
    // Background server (no main-thread queue); serialize concurrent requests
    // since a per-request QueryEngine over the shared BinaryView isn't
    // concurrency-safe (matches the prior timed_mutex behavior).
    cfg.use_queue = false;
    cfg.serialize_requests = true;
    // The serialize path honors these admission limits (503/408), same as the
    // CLI servers — previously the plugin server dropped queue backpressure.
    cfg.queue_admission_timeout_ms_fn = []() {
        return bnsql::runtime_settings().queue_admission_timeout_ms();
    };
    cfg.max_queue_fn = []() { return bnsql::runtime_settings().max_queue(); };
    // Capture this server's BinaryView by value into the executor. The lambda
    // runs on httplib worker threads; a captured Ref keeps the view alive for the
    // executor's lifetime, independent of the server registry.
    cfg.statement_executor =
        [view](const std::string& stmt, xsql::ScriptStatementResult& out) {
        if (!view) {
            out.success = false;
            out.error = "No binary loaded";
            return;
        }
        if (FileClosed(view)) {
            out.success = false;
            out.error = "The file was closed in Binary Ninja; this server is stopping";
            return;
        }
        std::lock_guard<std::mutex> query_lock(g_query_mutex);
        bnsql::QueryEngine qe(view);
        auto r = qe.query(stmt);
        out.columns = std::move(r.columns);
        out.rows.reserve(r.rows.size());
        for (auto& row : r.rows) out.rows.push_back(std::move(row.values));
        out.elapsed_ms = r.elapsed_ms;
        out.success = r.success;
        out.error = std::move(r.error);
    };
    // /status must carry `functions` + `settings` like the CLI servers. Cache the
    // function count once before starting so status_fn never touches the engine
    // on a worker thread. Read it straight from the view (same source as the
    // funcs table): other servers may be executing queries, and the GUI thread
    // must not wait on g_query_mutex.
    cfg.status_fn = [func_count]() { return bnsql::status_extra_json(func_count); };
    cfg.status_requires_auth = true;
    // GET /settings is auth-gated like the CLI servers' (thinclient extra routes
    // are raw, so the route checks the token itself).
    cfg.extra_routes = [auth_token](httplib::Server& svr) {
        svr.Get("/settings", [auth_token](const httplib::Request& req, httplib::Response& res) {
            if (!auth_token.empty()) {
                std::string tok;
                if (req.has_header("X-XSQL-Token")) tok = req.get_header_value("X-XSQL-Token");
                else if (req.has_header("Authorization")) {
                    auto a = req.get_header_value("Authorization");
                    if (a.rfind("Bearer ", 0) == 0) tok = a.substr(7);
                }
                if (!xsql::thinclient::detail::timing_safe_equal(tok, auth_token)) {
                    res.status = 401;
                    res.set_content("{\"success\":false,\"error\":\"Unauthorized\"}", "application/json");
                    return;
                }
            }
            res.set_content(bnsql::settings_to_json(bnsql::runtime_settings().snapshot()),
                            "application/json");
        });
    };

    auto server = std::make_shared<xsql::thinclient::http_query_server>(cfg);
    if (server->start() < 0) return nullptr;
    return server;
}

// Starts a server for `view` on the first free port at or above
// kDefaultHTTPPort, skipping ports held by other bnsql servers and ports another
// process has bound (libxsql binds exclusively). Registers the entry. Caller
// holds g_http_server_mutex.
static std::shared_ptr<xsql::thinclient::http_query_server> StartHTTPServerAutoPort(
    const Ref<BinaryView>& view, const std::string& bind_address,
    const std::string& auth_token) {
    const std::string func_count = std::to_string(view->GetAnalysisFunctionList().size());
    for (int port = kDefaultHTTPPort;
         port < kDefaultHTTPPort + kAutoPortAttempts && port <= 65535; ++port) {
        bool taken = false;
        for (const auto& [key, e] : g_http_servers) {
            (void)key;
            if (e.port == port) { taken = true; break; }
        }
        if (taken) continue;
        if (auto server = CreateHTTPServer(view, bind_address, port, auth_token, func_count)) {
            const int actual_port = server->port();
            const std::string base_url = "http://"
                + xsql::thinclient::format_connect_url_host(bind_address) + ":"
                + std::to_string(actual_port);
            g_http_servers[FileKey(view)] = HttpServerEntry{
                server, view, ViewLabel(view), base_url, actual_port, !auth_token.empty(), false};
            EnsureCloseWatch();
            return server;
        }
    }
    return nullptr;
}

static void StartHTTPServer(BinaryView* bv) {
    if (!bv) return;
    std::lock_guard<std::mutex> lock(g_http_server_mutex);
    PruneStoppedHTTPServers();
    auto existing = g_http_servers.find(FileKey(bv));
    if (existing != g_http_servers.end()) {
        std::string msg = existing->second.stopping
            ? std::string("HTTP server for this view is still stopping")
            : "HTTP server for this view already running on port " +
                  std::to_string(existing->second.port);
        ShowMessageBox("BNSQL HTTP Server", msg.c_str(), OKButtonSet, InformationIcon);
        return;
    }

    // Accept "port" or "host:port". The CLI has --bind and --token; the plugin
    // prompt used to hardcode loopback, so a GUI user had no way to expose the
    // server to another machine (or to protect it if they could). One field keeps
    // the common case a single keystroke. An empty port picks the first free port
    // from 8080, so starting a server per tab needs no port bookkeeping.
    std::string input;
    if (!GetTextLineInput(input, "HTTP Server Port",
                          "Enter port, or host:port to bind elsewhere\n"
                          "(empty = first free port from 8080, 0 = random port,\n"
                          "default host: 127.0.0.1):"))
        return;

    int port = -1;  // -1 = automatic
    std::string bind_address = "127.0.0.1";
    if (!input.empty()) {
        std::string port_part = input;
        // Rightmost colon splits host from port, so IPv6 literals in brackets
        // ("[::1]:8080") and bare "0.0.0.0:8080" both parse.
        const std::string::size_type colon = input.rfind(':');
        if (colon != std::string::npos) {
            bind_address = input.substr(0, colon);
            port_part = input.substr(colon + 1);
            if (bind_address.size() >= 2 && bind_address.front() == '[' && bind_address.back() == ']')
                bind_address = bind_address.substr(1, bind_address.size() - 2);
            if (bind_address.empty()) bind_address = "127.0.0.1";
        }
        if (!port_part.empty()) {
            try { port = std::stoi(port_part); if (port < 0 || port > 65535) throw 0; }
            catch (...) { ShowMessageBox("Error", "Invalid port", OKButtonSet, ErrorIcon); return; }
        }
    }

    // A non-loopback bind exposes a SQL endpoint that can execute Python (once
    // enable_python is set) to anything that can reach it. The CLI prints a
    // warning for this; in the GUI the equivalent is to offer the token up front
    // and make an unauthenticated exposure an explicit, confirmed choice.
    std::string auth_token;
    const bool non_loopback = bind_address != "127.0.0.1" && bind_address != "localhost"
                           && bind_address != "::1";
    if (non_loopback) {
        GetTextLineInput(auth_token, "Auth Token",
                         "Binding to " + bind_address + " (reachable off this machine).\n"
                         "Enter an auth token, or leave empty for no authentication:");
        if (auth_token.empty()) {
            if (!ShowMessageBox("BNSQL HTTP Server",
                                ("No authentication token set.\n\n"
                                 "The server on " + bind_address + " will accept queries from "
                                 "anyone who can reach it, with no credentials. Continue?").c_str(),
                                YesNoButtonSet, WarningIcon))
                return;
        }
    }

    Ref<BinaryView> server_view = AnalysisView(bv);
    const std::string label = ViewLabel(bv);
    std::shared_ptr<xsql::thinclient::http_query_server> server;
    if (port < 0) {
        server = StartHTTPServerAutoPort(server_view, bind_address, auth_token);
        if (!server) {
            ShowMessageBox("Error", "Failed to start HTTP server: no free port found from 8080",
                           OKButtonSet, ErrorIcon);
            return;
        }
    } else {
        const std::string func_count =
            std::to_string(server_view->GetAnalysisFunctionList().size());
        server = CreateHTTPServer(server_view, bind_address, port, auth_token, func_count);
        if (!server) {
            if (port > 0) {
                const std::string err = "Failed to start HTTP server on "
                    + xsql::thinclient::format_url_host(bind_address) + ":" + std::to_string(port)
                    + " (port already in use?).\n"
                    "Leave the port empty to pick a free one automatically.";
                ShowMessageBox("Error", err.c_str(), OKButtonSet, ErrorIcon);
            } else {
                ShowMessageBox("Error", "Failed to start HTTP server", OKButtonSet, ErrorIcon);
            }
            return;
        }
        const int actual_port = server->port();
        const std::string base_url = "http://"
            + xsql::thinclient::format_connect_url_host(bind_address) + ":"
            + std::to_string(actual_port);
        g_http_servers[FileKey(bv)] = HttpServerEntry{
            server, server_view, label, base_url, actual_port, !auth_token.empty(), false};
        EnsureCloseWatch();
    }

    const int actual_port = server->port();
    // Echo the ACTUAL bind address in the examples. Hardcoding 127.0.0.1 handed a
    // user who bound elsewhere a copy-pasteable command that cannot work; a
    // wildcard bind is dialed through its loopback.
    const std::string base_url = "http://"
        + xsql::thinclient::format_connect_url_host(bind_address) + ":"
        + std::to_string(actual_port);
    const std::string auth_hdr = auth_token.empty()
        ? std::string()
        : " -H \"Authorization: Bearer " + auth_token + "\"";
    std::string msg = "HTTP server started on "
        + xsql::thinclient::format_url_host(bind_address) + ":" + std::to_string(actual_port) +
        "\nView: " + label +
        (auth_token.empty() ? "" : "\nAuth: bearer token required") +
        "\n\nEndpoints:\n"
        "  GET  /help     - API documentation\n"
        "  POST /query    - Execute SQL\n"
        "  GET  /status   - Health check\n"
        "  GET  /settings - Runtime settings\n"
        "  POST /shutdown - Stop server\n\n"
        "Example:\n"
        "  curl " + base_url + "/help\n"
        "  curl -X POST " + base_url + "/query" + auth_hdr +
        " --data-binary \"SELECT name FROM funcs LIMIT 5\"";
    LogInfo("[bnsql] HTTP server started on %s:%d for %s",
            xsql::thinclient::format_url_host(bind_address).c_str(), actual_port, label.c_str());
    ShowMessageBox("BNSQL HTTP Server", msg.c_str(), OKButtonSet, InformationIcon);
}

// Lists the BinaryView of every open tab through Binary Ninja's bundled Python
// (the core API has no "open views" query and this plugin does not link the Qt
// UI layer -- same approach as the ui-context capture). Prints one
// "__BNSQL_VIEW__<hex handle>" line per view. The views are parked in a
// sandbox global until ReleaseTabViewsHold() so the handles stay valid while
// C++ takes its own references.
static const char* const k_list_tab_views_py = R"PY(
import binaryninja, ctypes
def _bnsql_collect():
    global _bnsql_tab_views
    _bnsql_tab_views = []
    seen = set()
    from binaryninjaui import UIContext
    for ctx in UIContext.allContexts() or []:
        for tab in ctx.getTabs() or []:
            frame = ctx.getViewFrameForTab(tab)
            if frame is None:
                continue
            bv = frame.getCurrentBinaryView()
            if bv is None:
                continue
            handle = ctypes.cast(bv.handle, ctypes.c_void_p).value
            if handle in seen:
                continue
            seen.add(handle)
            _bnsql_tab_views.append(bv)
            print('__BNSQL_VIEW__%x' % handle)
binaryninja.execute_on_main_thread_and_wait(_bnsql_collect)
)PY";

static void ReleaseTabViewsHold() {
    bnsql::python::execute_snippet("_bnsql_tab_views = []", "bnsql_tabs");
}

// Returns the views of all open tabs, or sets `error`.
static std::vector<Ref<BinaryView>> ListTabViews(std::string& error) {
    std::vector<Ref<BinaryView>> views;
    if (!bnsql::python::provider_available()) {
        error = "Binary Ninja Python is not available in this process";
        return views;
    }
    auto r = bnsql::python::execute_snippet(k_list_tab_views_py, "bnsql_tabs");
    if (!r.success) {
        error = r.error.empty() ? std::string("listing tabs failed") : r.error;
        ReleaseTabViewsHold();
        return views;
    }
    static const std::string marker = "__BNSQL_VIEW__";
    size_t pos = 0;
    while ((pos = r.output.find(marker, pos)) != std::string::npos) {
        pos += marker.size();
        const size_t end = r.output.find_first_not_of("0123456789abcdef", pos);
        const std::string hex = r.output.substr(pos, end == std::string::npos ? end : end - pos);
        pos = end == std::string::npos ? r.output.size() : end;
        if (hex.empty()) continue;
        const uintptr_t handle = static_cast<uintptr_t>(std::stoull(hex, nullptr, 16));
        if (!handle) continue;
        views.push_back(new BinaryView(
            BNNewViewReference(reinterpret_cast<BNBinaryView*>(handle))));
    }
    ReleaseTabViewsHold();
    if (views.empty()) error = "No open tabs with a binary view were found";
    return views;
}

// Starts a loopback server, on an automatically chosen free port, for every open
// tab that does not have one yet. No prompts.
static void StartHTTPServersForAllTabs(BinaryView*) {
    // Listing tabs runs Python that marshals to the GUI thread, so it must not
    // run on the GUI thread itself (same reason RunSQLQuery uses a worker).
    WorkerEnqueue([]() {
        std::string error;
        std::vector<Ref<BinaryView>> views = ListTabViews(error);
        std::string started, existing, failed;
        int started_count = 0;
        {
            std::lock_guard<std::mutex> lock(g_http_server_mutex);
            PruneStoppedHTTPServers();
            for (const auto& view : views) {
                auto it = g_http_servers.find(FileKey(view));
                if (it != g_http_servers.end()) {
                    existing += "  port " + std::to_string(it->second.port) +
                                (it->second.stopping ? " (stopping)" : "") + "  " +
                                it->second.label + "\n";
                    continue;
                }
                if (auto server = StartHTTPServerAutoPort(AnalysisView(view), "127.0.0.1",
                                                          std::string())) {
                    ++started_count;
                    started += "  port " + std::to_string(server->port()) + "  " +
                               ViewLabel(view) + "\n";
                    LogInfo("[bnsql] HTTP server started on 127.0.0.1:%d for %s",
                            server->port(), ViewLabel(view).c_str());
                } else {
                    failed += "  " + ViewLabel(view) + "\n";
                }
            }
        }
        std::string msg;
        if (views.empty()) {
            msg = "Could not start servers for all tabs:\n" + error;
        } else {
            msg = "Started " + std::to_string(started_count) + " HTTP server(s) on 127.0.0.1";
            if (!started.empty()) msg += ":\n" + started;
            if (!existing.empty()) msg += "\nAlready running:\n" + existing;
            if (!failed.empty()) msg += "\nNo free port found for:\n" + failed;
        }
        ExecuteOnMainThread([msg]() {
            ShowMessageBox("BNSQL HTTP Server", msg.c_str(), OKButtonSet, InformationIcon);
        });
    }, "BNSQL start servers for all tabs");
}

// Stops the current file's server; servers for other files keep running.
static void StopHTTPServer(BinaryView* bv) {
    if (!bv) return;
    std::shared_ptr<xsql::thinclient::http_query_server> server;
    int port = 0;
    BNFileMetadata* key = FileKey(bv);
    {
        std::lock_guard<std::mutex> lock(g_http_server_mutex);
        PruneStoppedHTTPServers();
        auto it = g_http_servers.find(key);
        if (it == g_http_servers.end()) {
            std::string msg = "No HTTP server is running for this view";
            if (!g_http_servers.empty())
                msg += "\n\nServers for other views (switch to that tab to stop one):\n" +
                       DescribeHTTPServers();
            ShowMessageBox(
                "BNSQL HTTP Server", msg.c_str(), OKButtonSet, InformationIcon);
            return;
        }
        if (it->second.stopping) {
            ShowMessageBox(
                "BNSQL HTTP Server", "HTTP server for this view is already stopping",
                OKButtonSet, InformationIcon);
            return;
        }

        port = it->second.port;
        server = it->second.server;
        it->second.stopping = true;
    }

    // stop() joins all HTTP handlers. A handler executing ui_context() can be
    // waiting for the GUI thread, so joining here on that same GUI thread forms
    // a cycle. Drain on BN's worker pool and return to the event loop so pending
    // UI-context captures can finish.
    WorkerEnqueue([server = std::move(server), port, key]() {
        server->stop();
        {
            std::lock_guard<std::mutex> lock(g_http_server_mutex);
            auto it = g_http_servers.find(key);
            if (it != g_http_servers.end() && it->second.server == server)
                g_http_servers.erase(it);
        }
        ExecuteOnMainThread([port]() {
            LogInfo("[bnsql] HTTP server on port %d stopped", port);
            const std::string msg =
                "HTTP server stopped (was on port " + std::to_string(port) + ")";
            ShowMessageBox(
                "BNSQL HTTP Server", msg.c_str(), OKButtonSet,
                InformationIcon);
        });
    }, "BNSQL HTTP server stop");
}

static void HTTPServerStatus(BinaryView* bv) {
    std::lock_guard<std::mutex> lock(g_http_server_mutex);
    PruneStoppedHTTPServers();
    std::string msg;
    if (!g_http_servers.empty()) {
        auto it = bv ? g_http_servers.find(FileKey(bv)) : g_http_servers.end();
        msg = "HTTP servers (" + std::to_string(g_http_servers.size()) + "):\n" +
              DescribeHTTPServers();
        if (it != g_http_servers.end() && !it->second.stopping) {
            msg += "\nThis view is served on port " + std::to_string(it->second.port) +
                "\n\nExample:\n"
                "  curl " + it->second.base_url + "/help\n"
                "  curl -X POST " + it->second.base_url + "/query" +
                (it->second.auth ? " -H \"Authorization: Bearer <token>\"" : "") +
                " --data-binary \"SELECT name FROM funcs LIMIT 5\"";
        } else {
            msg += "\nThis view has no HTTP server. Use Start HTTP Server to add one.";
        }
    } else {
        msg = "HTTP server is STOPPED\n\nUse Start HTTP Server to enable REST API access.";
    }
    ShowMessageBox("BNSQL HTTP Server Status", msg.c_str(), OKButtonSet, InformationIcon);
}
#endif // BNSQL_HAS_HTTP

// ============================================================================
// Plugin Registration
// ============================================================================

extern "C" {

BN_DECLARE_CORE_ABI_VERSION

BINARYNINJAPLUGIN bool CorePluginInit() {
    // No UI (headless host, e.g. the bnsql CLI's InitPlugins()): this plugin only adds GUI
    // menu commands, so there is nothing to register. Return true = loaded OK, did nothing.
    if (!IsUIEnabled()) {
        LogInfo("bnsql: UI not enabled (headless) - plugin skipped");
        return true;
    }

    LogInfo("bnsql: Initializing SQL interface for Binary Ninja");

    // Install the live UI-context capture (Binary Ninja Python UIContext snapshot)
    // so get_ui_context_json() returns real view/cursor/selection state in the GUI.
    bnsql::install_ui_context_capture();

    PluginCommand::Register("BNSQL\\Run SQL Query...", "Execute a SQL query", RunSQLQuery);
    PluginCommand::Register("BNSQL\\Show Tables", "Show available SQL tables", ShowTables);
#ifdef BNSQL_HAS_HTTP
    PluginCommand::Register("BNSQL\\Start HTTP Server...", "Start HTTP REST API server", StartHTTPServer);
    PluginCommand::Register("BNSQL\\Start HTTP Servers for All Tabs",
                            "Start a loopback HTTP server on a free port for every open tab",
                            StartHTTPServersForAllTabs);
    PluginCommand::Register("BNSQL\\Stop HTTP Server", "Stop HTTP server", StopHTTPServer);
    PluginCommand::Register("BNSQL\\HTTP Server Status", "Show HTTP server status", HTTPServerStatus);
#endif

    LogInfo("bnsql: Plugin initialized successfully");
    return true;
}

} // extern "C"
