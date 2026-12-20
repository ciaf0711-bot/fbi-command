
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const PORT = process.env.PORT || 3000;

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_PUBLIC_KEY =
    process.env.SUPABASE_PUBLISHABLE_KEY ||
    process.env.SUPABASE_ANON_KEY;

const SUPABASE_SERVICE_ROLE_KEY =
    process.env.SUPABASE_SERVICE_ROLE_KEY;

const OWNER_RESET_KEY = process.env.OWNER_RESET_KEY;

const OWNER_USERNAME = "edward.mark";
const OWNER_ID = "85ee45f5-6794-4be1-8744-bfc73a13f246";

if (!SUPABASE_URL || !SUPABASE_PUBLIC_KEY || !SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error("Missing Supabase environment variables.");
}

const admin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
    auth: {
        persistSession: false,
        autoRefreshToken: false
    }
});

const authClient = createClient(SUPABASE_URL, SUPABASE_PUBLIC_KEY, {
    auth: {
        persistSession: false,
        autoRefreshToken: false
    }
});

const ROLES = [
    "OWNER",
    "DIRECTOR",
    "DEPUTY DIRECTOR",
    "ADMIN",
    "SUPERVISOR",
    "AGENT"
];

const canManage = user =>
    ["OWNER", "DIRECTOR", "DEPUTY DIRECTOR", "ADMIN"].includes(user.role);

const isOwner = user => user.role === "OWNER";

function send(res, status, data) {
    res.writeHead(status, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store"
    });

    res.end(JSON.stringify(data));
}

function readBody(req) {
    return new Promise((resolve, reject) => {
        let body = "";

        req.on("data", chunk => {
            body += chunk;

            if (body.length > 1000000) {
                reject(new Error("Request is too large."));
                req.destroy();
            }
        });

        req.on("end", () => {
            try {
                resolve(body ? JSON.parse(body) : {});
            } catch {
                reject(new Error("Invalid JSON."));
            }
        });

        req.on("error", reject);
    });
}

function secureKeyMatch(provided, saved) {
    if (!provided || !saved) return false;

    const a = Buffer.from(String(provided));
    const b = Buffer.from(String(saved));

    if (a.length !== b.length) return false;

    return crypto.timingSafeEqual(a, b);
}

async function getProfile(userId) {
    const { data, error } = await admin
        .from("profiles")
        .select("id,username,display_name,role,avatar_url")
        .eq("id", userId)
        .maybeSingle();

    if (error) throw error;
    return data;
}

async function authenticate(req) {
    const authorization = req.headers.authorization || "";

    if (!authorization.startsWith("Bearer ")) {
        throw Object.assign(new Error("Authentication required."), {
            status: 401
        });
    }

    const token = authorization.slice(7);
    const { data, error } = await admin.auth.getUser(token);

    if (error || !data.user) {
        throw Object.assign(new Error("Your session has expired."), {
            status: 401
        });
    }

    const profile = await getProfile(data.user.id);

    if (!profile) {
        throw Object.assign(new Error("Account unavailable."), {
            status: 403
        });
    }

    return profile;
}

async function logActivity(user, action, details = "") {
    const { error } = await admin.from("activity_logs").insert({
        user_id: user.id,
        username: user.username,
        action,
        details
    });

    if (error) {
        console.error("ACTIVITY LOG ERROR:", error.message);
    }
}

async function getRows(table) {
    const { data, error } = await admin
        .from(table)
        .select("*")
        .order("created_at", { ascending: false })
        .limit(100);

    if (error) throw error;
    return data || [];
}

const resources = {
    "/api/reports": {
        table: "reports",
        fields: ["title", "category", "details"]
    },
    "/api/cases": {
        table: "cases",
        fields: ["title", "case_number", "details", "status"]
    },
    "/api/equipment": {
        table: "equipment",
        fields: ["name", "description", "image_url"]
    },
    "/api/requests": {
        table: "requests",
        fields: ["title", "details"]
    },
    "/api/announcements": {
        table: "announcements",
        fields: ["title", "body"]
    }
};

async function createRecord(config, body, user) {
    const record = {};

    for (const field of config.fields) {
        if (body[field] !== undefined) {
            record[field] = body[field];
        }
    }

    record.created_by = user.id;
    record.created_by_name = user.display_name || user.username;

    const { data, error } = await admin
        .from(config.table)
        .insert(record)
        .select("*")
        .single();

    if (error) throw error;

    await logActivity(
        user,
        "CREATE_" + config.table.toUpperCase(),
        record.title || record.name || ""
    );

    return data;
}

async function handler(req, res) {
    const url = new URL(req.url, "http://localhost");
    const route = url.pathname;

    // Health check
    if (req.method === "GET" && route === "/api/health") {
        return send(res, 200, {
            status: "online",
            system: "FBI COMMAND — NATIONAL CONTROL",
            version: "3.3.0"
        });
    }

    // Main page
    if (req.method === "GET" && route === "/") {
        res.writeHead(200, {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store"
        });

        return fs.createReadStream(
            path.join(__dirname, "index.html")
        ).pipe(res);
    }

    // Temporary OWNER password reset page
    if (req.method === "GET" && route === "/owner-reset") {
        if (!OWNER_RESET_KEY) {
            return send(res, 404, {
                error: "Page unavailable."
            });
        }

        res.writeHead(200, {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy":
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        });

        return res.end(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OWNER SECURITY RESET</title>
<style>
*{box-sizing:border-box}
body{
 margin:0;min-height:100vh;display:grid;place-items:center;
 background:#080808;color:#fff;font-family:Arial,sans-serif;
 padding:20px
}
.panel{
 width:100%;max-width:430px;background:#121212;
 border:1px solid #382020;border-radius:18px;padding:30px;
 box-shadow:0 20px 70px #000
}
h1{font-size:23px;color:#e33;margin:0 0 8px}
p{color:#999;font-size:13px;line-height:1.6}
label{display:block;margin:20px 0 8px;font-size:13px}
input{
 width:100%;padding:14px;border-radius:9px;
 border:1px solid #333;background:#080808;color:white;
 outline:none;font-size:15px
}
input:focus{border-color:#c22}
button{
 width:100%;padding:15px;margin-top:22px;
 background:#a71919;color:white;border:0;
 border-radius:9px;font-weight:bold;font-size:14px;
 cursor:pointer
}
button:disabled{opacity:.5}
#result{margin-top:18px;font-size:13px;line-height:1.6}
.footer{text-align:center;color:#555;font-size:11px;margin-top:25px}
</style>
</head>
<body>
<main class="panel">
<h1>OWNER SECURITY</h1>
<p>FBI COMMAND — ACCOUNT RECOVERY</p>
<form id="resetForm">
<label for="resetKey">SECURITY RESET KEY</label>
<input id="resetKey" type="password" autocomplete="off" required>
<label for="newPassword">NEW PASSWORD</label>
<input id="newPassword" type="password"
 minlength="12" maxlength="128"
 autocomplete="new-password" required>
<button id="submitButton" type="submit">UPDATE OWNER PASSWORD</button>
</form>
<div id="result" role="status"></div>
<div class="footer">AUTHORIZED OWNER RECOVERY</div>
</main>
<script>
const form = document.getElementById("resetForm");
const result = document.getElementById("result");
const button = document.getElementById("submitButton");

form.addEventListener("submit", async function(event) {
 event.preventDefault();
 button.disabled = true;
 result.textContent = "Processing securely...";

 try {
  const response = await fetch("/api/owner/reset-password", {
   method: "POST",
   headers: {"Content-Type": "application/json"},
   body: JSON.stringify({
    reset_key: document.getElementById("resetKey").value,
    password: document.getElementById("newPassword").value
   })
  });

  const data = await response.json();

  if (!response.ok || !data.success) {
   throw new Error(data.error || "Password update failed.");
  }

  result.style.color = "#55d68b";
  result.textContent =
   "Password updated successfully. Remove the reset key from Railway now.";
  form.reset();
 } catch(error) {
  result.style.color = "#ff7777";
  result.textContent = error.message;
 } finally {
  button.disabled = false;
 }
});
</script>
</body>
</html>`);
    }

    // OWNER password reset API
    if (
        req.method === "POST" &&
        route === "/api/owner/reset-password"
    ) {
        if (!OWNER_RESET_KEY) {
            return send(res, 503, {
                error: "Password reset is not configured."
            });
        }

        const body = await readBody(req);

        if (!secureKeyMatch(body.reset_key, OWNER_RESET_KEY)) {
            return send(res, 403, {
                error: "Invalid reset key."
            });
        }

        const password = String(body.password || "");

        if (password.length < 12 || password.length > 128) {
            return send(res, 400, {
                error: "Password must be between 12 and 128 characters."
            });
        }

        const { data: profile, error: profileError } = await admin
            .from("profiles")
            .select("id,username,display_name,role")
            .eq("id", OWNER_ID)
            .maybeSingle();

        if (
            profileError ||
            !profile ||
            profile.username !== OWNER_USERNAME ||
            profile.role !== "OWNER"
        ) {
            console.error(
                "OWNER RESET PROFILE ERROR:",
                profileError?.message || "Owner profile not found."
            );

            return send(res, 404, {
                error: "OWNER account not found."
            });
        }

        const { data: authData, error: authLookupError } =
            await admin.auth.admin.getUserById(OWNER_ID);

        if (authLookupError || !authData.user) {
            console.error(
                "OWNER AUTH LOOKUP ERROR:",
                authLookupError?.message || "Auth user not found."
            );

            return send(res, 404, {
                error: "OWNER authentication account not found."
            });
        }

        const { error: updateError } =
            await admin.auth.admin.updateUserById(OWNER_ID, {
                password
            });

        if (updateError) {
            console.error(
                "OWNER PASSWORD RESET ERROR:",
                updateError.message
            );

            return send(res, 500, {
                error: "Password update failed."
            });
        }

        await logActivity(
            profile,
            "OWNER_PASSWORD_RESET",
            "OWNER password updated"
        );

        return send(res, 200, {
            success: true,
            message: "OWNER password updated successfully."
        });
    }

    // Username-based login
    if (req.method === "POST" && route === "/api/login") {
        const body = await readBody(req);

        const username = String(body.username || "")
            .trim()
            .toLowerCase();

        const password = String(body.password || "");

        if (!username || !password) {
            return send(res, 400, {
                error: "Enter your username and password."
            });
        }

        const { data: profile, error: profileError } = await admin
            .from("profiles")
            .select("id,username,display_name,role,avatar_url")
            .ilike("username", username)
            .maybeSingle();

        if (profileError) {
            console.error(
                "LOGIN PROFILE ERROR:",
                profileError.message
            );

            return send(res, 500, {
                error: "Unable to verify account. Check server logs."
            });
        }

        if (!profile) {
            return send(res, 401, {
                error: "Invalid username or password."
            });
        }

        const { data: authData, error: authError } =
            await admin.auth.admin.getUserById(profile.id);

        if (authError || !authData.user?.email) {
            console.error(
                "LOGIN AUTH USER ERROR:",
                authError?.message || "Auth user or email not found."
            );

            return send(res, 401, {
                error: "Account authentication record not found."
            });
        }

        const { data: loginData, error: loginError } =
            await authClient.auth.signInWithPassword({
                email: authData.user.email,
                password
            });

        if (loginError || !loginData.session) {
            console.error(
                "LOGIN AUTH ERROR:",
                loginError?.message || "No session returned."
            );

            return send(res, 401, {
                error: "Invalid username or password."
            });
        }

        await logActivity(profile, "LOGIN", "Successful login");

        return send(res, 200, {
            token: loginData.session.access_token,
            profile
        });
    }

    let user;

    try {
        user = await authenticate(req);
    } catch (error) {
        return send(res, error.status || 401, {
            error: error.message
        });
    }

    if (req.method === "GET" && route === "/api/me") {
        return send(res, 200, { profile: user });
    }

    if (req.method === "GET" && route === "/api/dashboard") {
        const results = await Promise.all([
            admin.from("profiles").select("id", { count: "exact", head: true }),
            admin.from("reports").select("id", { count: "exact", head: true }),
            admin.from("cases").select("id", { count: "exact", head: true })
                .neq("status", "Closed"),
            admin.from("equipment").select("id", { count: "exact", head: true }),
            admin.from("reports").select("id,title,status,created_at")
                .order("created_at", { ascending: false }).limit(5),
            admin.from("announcements").select("id,title,created_at")
                .order("created_at", { ascending: false }).limit(5)
        ]);

        for (const result of results) {
            if (result.error) throw result.error;
        }

        return send(res, 200, {
            members: results[0].count || 0,
            reports: results[1].count || 0,
            open_cases: results[2].count || 0,
            equipment: results[3].count || 0,
            latest_reports: results[4].data || [],
            latest_announcements: results[5].data || []
        });
    }

    if (req.method === "GET" && resources[route]) {
        const config = resources[route];

        return send(res, 200, {
            items: await getRows(config.table)
        });
    }

    if (req.method === "POST" && resources[route]) {
        const config = resources[route];
        const body = await readBody(req);

        if (route === "/api/equipment" && !isOwner(user)) {
            return send(res, 403, {
                error: "Only the OWNER can add equipment."
            });
        }

        if (route === "/api/announcements" && !canManage(user)) {
            return send(res, 403, {
                error: "You do not have permission to publish announcements."
            });
        }

        const item = await createRecord(config, body, user);

        return send(res, 201, { item });
    }

    if (req.method === "GET" && route === "/api/notifications") {
        return send(res, 200, {
            notifications: await getRows("notifications")
        });
    }

    if (req.method === "GET" && route === "/api/logs") {
        if (!canManage(user)) {
            return send(res, 403, {
                error: "Permission denied."
            });
        }

        return send(res, 200, {
            logs: await getRows("activity_logs")
        });
    }

    if (req.method === "GET" && route === "/api/admin/users") {
        if (!canManage(user)) {
            return send(res, 403, {
                error: "Permission denied."
            });
        }

        const { data, error } = await admin
            .from("profiles")
            .select("id,username,display_name,role")
            .order("username");

        if (error) throw error;

        return send(res, 200, {
            users: data || []
        });
    }

    if (req.method === "POST" && route === "/api/admin/users") {
        if (!isOwner(user)) {
            return send(res, 403, {
                error: "Only the OWNER can create accounts."
            });
        }

        const body = await readBody(req);

        const username = String(body.username || "")
            .trim()
            .toLowerCase();

        const displayName = String(body.display_name || "").trim();
        const password = String(body.password || "");
        const role = String(body.role || "AGENT");

        if (
            !/^[a-z0-9._-]{3,30}$/.test(username) ||
            !displayName ||
            password.length < 8
        ) {
            return send(res, 400, {
                error: "Check the username, display name and password."
            });
        }

        if (!["ADMIN", "SUPERVISOR", "AGENT"].includes(role)) {
            return send(res, 400, {
                error: "This role cannot be assigned through this form."
            });
        }

        const email = `${username}@fbi-command.local`;

        const { data: created, error: createError } =
            await admin.auth.admin.createUser({
                email,
                password,
                email_confirm: true
            });

        if (createError) throw createError;

        const { error: profileError } = await admin
            .from("profiles")
            .insert({
                id: created.user.id,
                username,
                display_name: displayName,
                role
            });

        if (profileError) {
            await admin.auth.admin.deleteUser(created.user.id);
            throw profileError;
        }

        await logActivity(user, "CREATE_USER", username);

        return send(res, 201, { success: true });
    }

    return send(res, 404, {
        error: "Endpoint not found."
    });
}

const server = http.createServer(async (req, res) => {
    try {
        await handler(req, res);
    } catch (error) {
        console.error("Server error:", error.message);

        if (!res.headersSent) {
            send(res, 500, {
                error: "A server error occurred. Check the hosting logs."
            });
        }
    }
});

server.listen(PORT, () => {
    console.log(`FBI COMMAND is running on port ${PORT}`);
});
