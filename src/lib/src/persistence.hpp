// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

/**
 * persistence.hpp - Shared save/persistence helpers for bnsql mutations
 */

#pragma once

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <functional>
#include <string>
#include <type_traits>
#include <utility>

#include "binaryninjaapi.h"

namespace bnsql {
namespace persistence {

using namespace BinaryNinja;

template <typename Builder, typename = void>
struct has_legacy_on_commit : std::false_type {};

template <typename Builder>
struct has_legacy_on_commit<
    Builder,
    std::void_t<decltype(std::declval<Builder&>().on_commit(
        std::declval<std::function<void()>>()))>> : std::true_type {};

template <typename MemberFunction>
struct member_function_argument;

template <typename Result, typename Owner, typename Arg>
struct member_function_argument<Result (Owner::*)(Arg)> {
    using type = std::decay_t<Arg>;
};

// Bridge libxsql's former on_commit(fn) builder API and its transaction-hooks
// replacement. Keeping this at the bnsql boundary preserves standalone builds
// across the supported libxsql API generations.
template <typename Builder, typename Fn>
void install_commit_hook(Builder& builder, Fn&& fn) {
    std::function<void()> hook(std::forward<Fn>(fn));
    if constexpr (has_legacy_on_commit<Builder>::value) {
        builder.on_commit(std::move(hook));
    } else {
        using Hooks = typename member_function_argument<
            decltype(&Builder::transaction_hooks)>::type;
        Hooks hooks;
        // TransactionHooks gained a connection-state argument after its initial
        // introduction. A generic adapter accepts either signature while the
        // bnsql action itself remains state-independent.
        hooks.commit =
            [hook = std::move(hook)](auto&&...) noexcept { hook(); };
        builder.transaction_hooks(std::move(hooks));
    }
}

inline bool ends_with_bndb_case_insensitive(const std::string& path) {
    static constexpr const char* kExt = ".bndb";
    constexpr size_t kExtLen = 5;
    if (path.size() < kExtLen) return false;
    auto tail = path.substr(path.size() - kExtLen);
    std::transform(tail.begin(), tail.end(), tail.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return tail == kExt;
}

inline std::string derive_bndb_path(const std::string& source_path) {
    if (source_path.empty()) return {};
    if (ends_with_bndb_case_insensitive(source_path)) {
        return source_path;
    }

    const auto slash = source_path.find_last_of("/\\");
    const auto dot = source_path.find_last_of('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) {
        return source_path + ".bndb";
    }
    return source_path.substr(0, dot) + ".bndb";
}

inline bool save_binary_view_on_current_thread(
    const Ref<BinaryView>& bv,
    std::string* error_out,
    std::string* saved_path_out)
{
    auto set_error = [&](const std::string& msg) {
        if (error_out) *error_out = msg;
    };

    if (!bv) {
        set_error("No BinaryView context");
        return false;
    }

    auto file = bv->GetFile();
    if (!file) {
        set_error("No FileMetadata for BinaryView");
        return false;
    }

    // Database writes go through the file's Raw view, as Binary Ninja's own
    // save and the Python FileMetadata.save_auto_snapshot()/create_database() do.
    // Passing the analysed view (e.g. PE) made the GUI report "Unable to read
    // file contents to store into database".
    Ref<BinaryView> db_view = file->GetViewOfType("Raw");
    if (!db_view) db_view = bv;

    auto current_database_path = [&]() -> std::string {
        std::string filename = file->GetFilename();
        if (filename.empty()) filename = file->GetOriginalFilename();
        if (filename.empty()) return {};
        return derive_bndb_path(filename);
    };

    std::string created_path;
    bool created_database_this_call = false;
    if (!file->IsBackedByDatabase()) {
        created_path = current_database_path();
        if (created_path.empty()) {
            set_error("Cannot save: BinaryView has no associated filename");
            return false;
        }
        if (!db_view->CreateDatabase(created_path)) {
            set_error("Failed to create database: " + created_path);
            return false;
        }
        created_database_this_call = true;
    }

    if (!db_view->SaveAutoSnapshot()) {
        // Fall back to a full database write on the open path through the
        // analysed view, the write bnsql relied on before the Raw view: headless,
        // the analysed view's snapshot never succeeds and its CreateDatabase
        // does. A failed CreateDatabase through the Raw view leaves the file no
        // longer backed by its database, so it is not the fallback.
        std::string save_path;
        if (file->IsBackedByDatabase() && !created_database_this_call) {
            save_path = file->GetFilename();
            if (save_path.empty()) save_path = current_database_path();
        } else {
            save_path = current_database_path();
            if (save_path.empty()) save_path = created_path;
        }
        if (save_path.empty()) {
            set_error("SaveAutoSnapshot failed and no database path is available");
            return false;
        }
        if (!bv->CreateDatabase(save_path)) {
            set_error("SaveAutoSnapshot failed for: " + save_path + " (CreateDatabase fallback failed)");
            return false;
        }
        created_path = save_path;
    }

    if (saved_path_out) {
        std::string saved = file->GetFilename();
        if (saved.empty()) saved = file->GetOriginalFilename();
        if (saved.empty()) saved = created_path;
        *saved_path_out = saved;
    }

    return true;
}

// Persist the view's database. In the GUI, the save runs on Binary Ninja's main
// thread, the same thread File > Save uses. Saving from an HTTP worker thread
// while the GUI has the database open makes Binary Ninja show "Error while
// saving database snapshot: Unable to read file contents to store into
// database", even though the snapshot itself is written. Headless hosts (CLI)
// have no GUI thread to collide with and save in place as before. The caller
// must not hold anything the GUI thread may wait on.
inline bool save_binary_view(
    const Ref<BinaryView>& bv,
    std::string* error_out = nullptr,
    std::string* saved_path_out = nullptr)
{
    if (!IsUIEnabled() || IsMainThread())
        return save_binary_view_on_current_thread(bv, error_out, saved_path_out);

    bool ok = false;
    std::string error, saved_path;
    ExecuteOnMainThreadAndWait([&]() {
        ok = save_binary_view_on_current_thread(bv, &error, &saved_path);
    });
    if (error_out) *error_out = error;
    if (saved_path_out) *saved_path_out = saved_path;
    return ok;
}

} // namespace persistence
} // namespace bnsql
