// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include "mcp_server.hpp"

#include <fastmcpp/mcp/handler.hpp>
#include <fastmcpp/server/sse_server.hpp>
#include <fastmcpp/tools/manager.hpp>
#include <fastmcpp/tools/tool.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <sstream>

namespace bnsql {

using Json = nlohmann::json;

class MCPServer::Impl {
public:
    fastmcpp::tools::ToolManager tool_manager;
    std::unique_ptr<fastmcpp::server::SseServerWrapper> server;
};

MCPServer::MCPServer() = default;

MCPServer::~MCPServer() {
    stop();
}

MCPQueueResult MCPServer::queue_and_wait(MCPPendingCommand::Type type, const std::string& input) {
    if (!running_.load()) {
        return {false, "Error: MCP server is not running"};
    }

    auto cmd = std::make_shared<MCPPendingCommand>();
    cmd->type = type;
    cmd->input = input;
    cmd->completed = false;

    {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        pending_commands_.push(cmd);
    }
    queue_cv_.notify_one();

    {
        std::unique_lock<std::mutex> lock(cmd->done_mutex);
        cmd->done_cv.wait(lock, [&]() { return cmd->completed || !running_.load(); });
    }

    if (!cmd->completed) {
        return {false, "Error: MCP server stopped"};
    }

    return {cmd->success, cmd->result};
}

int MCPServer::start(int port, QueryCallback query_cb,
                     const std::string& bind_addr) {
    if (running_.load()) {
        return port_;
    }

    query_cb_ = query_cb;
    bind_addr_ = bind_addr;

    impl_ = std::make_unique<Impl>();

    // Register sql_query tool - direct SQL execution
    Json query_input_schema = {
        {"type", "object"},
        {"properties", {
            {"query", {
                {"type", "string"},
                {"description", "SQL query to execute against the Binary Ninja database"}
            }}
        }},
        {"required", Json::array({"query"})}
    };

    // No outputSchema: the tool returns text content, not structuredContent.
    // Declaring an outputSchema without returning structuredContent violates the
    // MCP spec, and clients that enforce it (the official Python SDK, Copilot
    // CLI) reject every call.
    fastmcpp::tools::Tool sql_query_tool{
        "sql_query",
        query_input_schema,
        Json(),
        [this](const Json& args) -> Json {
            std::string query = args.value("query", "");
            if (query.empty()) {
                return Json{
                    {"content", Json::array({
                        Json{{"type", "text"}, {"text", "Error: missing query"}}
                    })},
                    {"isError", true}
                };
            }

            auto result = queue_and_wait(MCPPendingCommand::Type::Query, query);

            // MCP tools/call expects content array format
            return Json{
                {"content", Json::array({
                    Json{{"type", "text"}, {"text", result.payload}}
                })},
                {"isError", !result.success}
            };
        }
    };
    sql_query_tool.set_description("Execute a SQL query against the Binary Ninja database and return results");
    impl_->tool_manager.register_tool(sql_query_tool);

    // Create MCP handler
    std::unordered_map<std::string, std::string> descriptions = {
        {"sql_query", "Execute a SQL query against the Binary Ninja database and return results"}
    };

    auto handler = fastmcpp::mcp::make_mcp_handler(
        "bnsql",
        "1.0.0",
        impl_->tool_manager,
        descriptions
    );

    // Create and start SSE server
    impl_->server = std::make_unique<fastmcpp::server::SseServerWrapper>(
        handler,
        bind_addr_,
        port,
        "/sse",
        "/messages"
    );

    // Admit queued tool calls before the SSE accept loop can answer a client:
    // otherwise a fast client that connects on /sse and sends tools/call right
    // after bind can observe running_ == false and get "MCP server is not running".
    port_ = port;
    running_.store(true);

    if (!impl_->server->start()) {
        running_.store(false);
        port_ = 0;
        impl_.reset();
        return -1;
    }

    return port_;
}

void MCPServer::set_interrupt_check(std::function<bool()> check) {
    interrupt_check_ = check;
}

void MCPServer::wait() {
    while (running_.load()) {
        if (interrupt_check_ && interrupt_check_()) {
            stop();
            break;
        }

        std::shared_ptr<MCPPendingCommand> cmd;

        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            if (queue_cv_.wait_for(lock, std::chrono::milliseconds(100),
                                   [this]() { return !pending_commands_.empty() || !running_.load(); })) {
                if (!pending_commands_.empty()) {
                    cmd = pending_commands_.front();
                    pending_commands_.pop();
                }
            }
        }

        if (cmd) {
            try {
                if (cmd->type == MCPPendingCommand::Type::Query && query_cb_) {
                    MCPQueryOutcome outcome = query_cb_(cmd->input);
                    cmd->result = std::move(outcome.text);
                    cmd->success = outcome.success;
                } else {
                    cmd->result = "Error: No handler for command type";
                    cmd->success = false;
                }
            } catch (const std::exception& e) {
                cmd->result = std::string("Error: ") + e.what();
                cmd->success = false;
            }

            {
                std::lock_guard<std::mutex> lock(cmd->done_mutex);
                cmd->completed = true;
            }
            cmd->done_cv.notify_one();
        }
    }
}

void MCPServer::stop() {
    running_.store(false);
    queue_cv_.notify_all();
    complete_pending_commands("Error: MCP server stopped");

    if (impl_ && impl_->server) {
        impl_->server->stop();
    }
}

void MCPServer::complete_pending_commands(const std::string& result) {
    std::queue<std::shared_ptr<MCPPendingCommand>> pending;
    {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        std::swap(pending, pending_commands_);
    }

    while (!pending.empty()) {
        auto cmd = pending.front();
        pending.pop();
        if (!cmd) continue;

        {
            std::lock_guard<std::mutex> lock(cmd->done_mutex);
            if (!cmd->completed) {
                cmd->result = result;
                cmd->completed = true;
            }
        }
        cmd->done_cv.notify_one();
    }
}

std::string format_mcp_info(
    const std::string& database_name,
    size_t function_count,
    const std::string& url
) {
    std::ostringstream ss;
    ss << "MCP SERVER ACTIVE\n";
    ss << "Database: " << database_name << "\n";
    ss << "Functions: " << function_count << "\n\n";

    ss << "AVAILABLE TOOLS:\n";
    ss << "  sql_query   - Execute SQL query directly\n\n";

    ss << "SSE Endpoint: " << url << "/sse\n";
    ss << "Message Endpoint: " << url << "/messages\n\n";

    ss << "MCP CLIENT CONFIGURATION:\n";
    ss << "Add to your MCP client (e.g., Claude Desktop):\n";
    ss << "{\n";
    ss << "  \"mcpServers\": {\n";
    ss << "    \"bnsql\": {\n";
    ss << "      \"url\": \"" << url << "/sse\"\n";
    ss << "    }\n";
    ss << "  }\n";
    ss << "}\n\n";

    ss << "EXAMPLE CURL COMMANDS:\n";
    ss << "  # List available tools\n";
    ss << "  curl -X POST " << url << "/messages \\\n";
    ss << "    -H \"Content-Type: application/json\" \\\n";
    ss << "    -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}'\n\n";

    ss << "  # Execute SQL query\n";
    ss << "  curl -X POST " << url << "/messages \\\n";
    ss << "    -H \"Content-Type: application/json\" \\\n";
    ss << "    -d '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"sql_query\",\"arguments\":{\"query\":\"SELECT name FROM funcs LIMIT 5\"}}}'\n";

    return ss.str();
}

} // namespace bnsql
