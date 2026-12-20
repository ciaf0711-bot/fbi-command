
const http = require("http");
const fs = require("fs");
const path = require("path");
const { createClient } = require("@supabase/supabase-js");

const PORT = process.env.PORT || 3000;

const SUPABASE_URL = process.env.SUPABASE_URL;
const PUBLIC_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;
const SECRET_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

const APP_URL = (
  process.env.APP_URL ||
  "https://fbi-command-production.up.railway.app"
).replace(/\/+$/, "");

if (!SUPABASE_URL || !PUBLIC_KEY || !SECRET_KEY) {
  console.error("Missing Supabase environment variables.");
  process.exit(1);
}

const authClient = createClient(SUPABASE_URL, PUBLIC_KEY, {
  auth: {
    persistSession: false,
    autoRefreshToken: false,
    flowType: "pkce"
  }
});

const admin = createClient(SUPABASE_URL, SECRET_KEY, {
  auth: {
    persistSession: false,
    autoRefreshToken: false
  }
});

const loginAttempts = new Map();
const recoveryAttempts = new Map();

const ALLOWED_ROLES = [
  "ADMIN",
  "SUPERVISOR",
  "AGENT"
];

function send(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });

  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";

    req.on("data", chunk => {
      body += chunk;

      if (body.length > 20000) {
        reject(new Error("الطلب كبير جدًا"));
        req.destroy();
      }
    });

    req.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch {
        reject(new Error("بيانات غير صحيحة"));
      }
    });

    req.on("error", reject);
  });
}

function getClientKey(req) {
  return req.socket.remoteAddress || "unknown";
}

function checkLimit(store, req, max, minutes) {
  const key = getClientKey(req);
  const now = Date.now();
  const record = store.get(key);

  if (!record || now - record.startedAt > minutes * 60 * 1000) {
    store.set(key, {
      count: 0,
      startedAt: now
    });

    return false;
  }

  return record.count >= max;
}

function recordAttempt(store, req) {
  const key = getClientKey(req);
  const now = Date.now();
  const record = store.get(key);

  if (!record || now - record.startedAt > 15 * 60 * 1000) {
    store.set(key, {
      count: 1,
      startedAt: now
    });
  } else {
    record.count++;
  }
}

function isLoginLimited(req) {
  return checkLimit(loginAttempts, req, 8, 10);
}

function recordLoginFailure(req) {
  recordAttempt(loginAttempts, req);
}

async function getUser(req) {
  const header = req.headers.authorization || "";

  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) return null;

  const { data, error } = await admin.auth.getUser(token);

  if (error || !data.user) return null;

  return data.user;
}

async function getProfile(id) {
  const { data, error } = await admin
    .from("profiles")
    .select("id,username,display_name,role")
    .eq("id", id)
    .single();

  if (error) return null;

  return data;
}

async function requireLogin(req, res) {
  const user = await getUser(req);

  if (!user) {
    send(res, 401, {
      error: "يلزم تسجيل الدخول"
    });

    return null;
  }

  const profile = await getProfile(user.id);

  if (!profile) {
    send(res, 404, {
      error: "ملف العضو غير موجود"
    });

    return null;
  }

  return {
    auth: user,
    profile
  };
}

async function requireOwner(req, res) {
  const session = await requireLogin(req, res);

  if (!session) return null;

  if (session.profile.role !== "OWNER") {
    send(res, 403, {
      error: "هذه الصلاحية للمالك فقط"
    });

    return null;
  }

  return session;
}

async function getCount(role) {
  let query = admin
    .from("profiles")
    .select("id", {
      count: "exact",
      head: true
    });

  if (role) {
    query = query.eq("role", role);
  }

  const { count, error } = await query;

  if (error) throw error;

  return count || 0;
}

const server = http.createServer(async (req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");

  res.setHeader(
    "Referrer-Policy",
    "strict-origin-when-cross-origin"
  );

  const requestUrl = new URL(req.url, "http://localhost");
  const route = requestUrl.pathname;

  try {

    // الصفحة الرئيسية وصفحة الاستعادة
    if (
      req.method === "GET" &&
      (route === "/" || route === "/reset-password")
    ) {
      const file = path.join(__dirname, "index.html");

      return fs.readFile(file, (err, content) => {
        if (err) {
          return send(res, 500, {
            error: "تعذر تحميل الموقع"
          });
        }

        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store"
        });

        res.end(content);
      });
    }

    // حالة النظام
    if (req.method === "GET" && route === "/api/health") {
      return send(res, 200, {
        status: "online",
        system: "FBI COMMAND",
        version: "2.2.0"
      });
    }

    // إرسال رسالة استعادة كلمة المرور
    if (
      req.method === "POST" &&
      route === "/api/password/recovery"
    ) {
      if (checkLimit(recoveryAttempts, req, 3, 15)) {
        return send(res, 429, {
          error: "طلبات كثيرة. حاول لاحقًا."
        });
      }

      recordAttempt(recoveryAttempts, req);

      const body = await readBody(req);

      const username = String(body.username || "")
        .trim()
        .toLowerCase();

      const genericMessage =
        "إذا كان الحساب موجودًا فستصلك رسالة استعادة.";

      if (!/^[a-z0-9._-]{3,24}$/.test(username)) {
        return send(res, 200, {
          message: genericMessage
        });
      }

      const { data: profile } = await admin
        .from("profiles")
        .select("id")
        .eq("username", username)
        .maybeSingle();

      if (profile) {
        const { data: account } =
          await admin.auth.admin.getUserById(profile.id);

        const email = account?.user?.email;

        if (email) {
          const redirectTo = APP_URL + "/reset-password";

          const { error } =
            await authClient.auth.resetPasswordForEmail(email, {
              redirectTo
            });

          if (error) {
            console.error(
              "Recovery email error:",
              error.message
            );
          }
        }
      }

      return send(res, 200, {
        message: genericMessage
      });
    }

    // تبادل رمز الاستعادة عن طريق PKCE
    if (
      req.method === "POST" &&
      route === "/api/password/exchange"
    ) {
      const body = await readBody(req);

      const code = String(body.code || "").trim();

      if (!code || code.length > 4096) {
        return send(res, 400, {
          error: "رابط الاستعادة غير صالح."
        });
      }

      const { data, error } =
        await authClient.auth.exchangeCodeForSession(code);

      if (error || !data.session) {
        console.error(
          "Recovery exchange error:",
          error?.message || "No session returned"
        );

        return send(res, 401, {
          error: "تعذر التحقق من رابط الاستعادة. اطلب رابطًا جديدًا."
        });
      }

      return send(res, 200, {
        access_token: data.session.access_token
      });
    }

    // تعيين كلمة المرور الجديدة
    if (
      req.method === "POST" &&
      route === "/api/password/update"
    ) {
      const body = await readBody(req);

      const accessToken = String(body.access_token || "");
      const newPassword = String(body.password || "");

      if (!accessToken) {
        return send(res, 400, {
          error: "رابط الاستعادة غير صالح أو منتهي."
        });
      }

      if (newPassword.length < 12) {
        return send(res, 400, {
          error: "كلمة المرور يجب أن تكون 12 حرفًا على الأقل."
        });
      }

      if (newPassword.length > 128) {
        return send(res, 400, {
          error: "كلمة المرور طويلة جدًا."
        });
      }

      const { data: authData, error: authError } =
        await admin.auth.getUser(accessToken);

      if (authError || !authData.user) {
        return send(res, 401, {
          error: "انتهت صلاحية رابط الاستعادة. اطلب رابطًا جديدًا."
        });
      }

      const { error: updateError } =
        await admin.auth.admin.updateUserById(
          authData.user.id,
          {
            password: newPassword
          }
        );

      if (updateError) {
        console.error(
          "Password update error:",
          updateError.message
        );

        return send(res, 400, {
          error: "تعذر تحديث كلمة المرور."
        });
      }

      return send(res, 200, {
        message: "تم تحديث كلمة المرور بنجاح."
      });
    }

    // تسجيل الدخول
    if (req.method === "POST" && route === "/api/login") {
      if (isLoginLimited(req)) {
        return send(res, 429, {
          error: "محاولات كثيرة. حاول لاحقًا."
        });
      }

      const body = await readBody(req);

      const username = String(body.username || "")
        .trim()
        .toLowerCase();

      const password = String(body.password || "");

      if (
        !/^[a-z0-9._-]{3,24}$/.test(username) ||
        !password
      ) {
        recordLoginFailure(req);

        return send(res, 400, {
          error: "تحقق من بيانات الدخول"
        });
      }

      const { data: profileData, error: profileError } =
        await admin
          .from("profiles")
          .select("id")
          .eq("username", username)
          .single();

      if (profileError || !profileData) {
        recordLoginFailure(req);

        return send(res, 401, {
          error: "اسم المستخدم أو كلمة المرور غير صحيحة"
        });
      }

      const { data: accountData, error: accountError } =
        await admin.auth.admin.getUserById(profileData.id);

      const email = accountData?.user?.email;

      if (accountError || !email) {
        return send(res, 401, {
          error: "تعذر التحقق من الحساب"
        });
      }

      const { data, error } =
        await authClient.auth.signInWithPassword({
          email,
          password
        });

      if (error || !data.session) {
        recordLoginFailure(req);

        return send(res, 401, {
          error: "اسم المستخدم أو كلمة المرور غير صحيحة"
        });
      }

      loginAttempts.delete(getClientKey(req));

      const profile = await getProfile(data.user.id);

      if (!profile) {
        return send(res, 403, {
          error: "ملف العضو غير موجود"
        });
      }

      return send(res, 200, {
        message: "تم تسجيل الدخول",
        token: data.session.access_token,
        user: profile
      });
    }

    // بيانات العضو الحالي
    if (req.method === "GET" && route === "/api/me") {
      const session = await requireLogin(req, res);

      if (!session) return;

      return send(res, 200, {
        user: session.profile
      });
    }

    // لوحة الإحصائيات
    if (req.method === "GET" && route === "/api/dashboard") {
      const session = await requireLogin(req, res);

      if (!session) return;

      const [
        totalMembers,
        owners,
        admins,
        supervisors,
        agents
      ] = await Promise.all([
        getCount(),
        getCount("OWNER"),
        getCount("ADMIN"),
        getCount("SUPERVISOR"),
        getCount("AGENT")
      ]);

      return send(res, 200, {
        system: "FBI COMMAND",
        version: "2.2.0",
        founder: "Turki Saud Alzahrani",
        statistics: {
          totalMembers,
          owners,
          admins,
          supervisors,
          agents
        }
      });
    }

    // عرض الأعضاء - المالك فقط
    if (
      req.method === "GET" &&
      route === "/api/admin/users"
    ) {
      const owner = await requireOwner(req, res);

      if (!owner) return;

      const { data, error } = await admin
        .from("profiles")
        .select("id,username,display_name,role")
        .order("username", {
          ascending: true
        })
        .limit(200);

      if (error) {
        return send(res, 500, {
          error: "تعذر تحميل الأعضاء"
        });
      }

      return send(res, 200, {
        users: data || []
      });
    }

    // إنشاء حساب جديد - المالك فقط
    if (
      req.method === "POST" &&
      route === "/api/admin/users"
    ) {
      const owner = await requireOwner(req, res);

      if (!owner) return;

      const body = await readBody(req);

      const username = String(body.username || "")
        .trim()
        .toLowerCase();

      const displayName = String(body.display_name || "")
        .trim();

      const password = String(body.password || "");
      const role = String(body.role || "AGENT");

      if (!/^[a-z0-9._-]{3,24}$/.test(username)) {
        return send(res, 400, {
          error: "اسم المستخدم غير صالح"
        });
      }

      if (
        displayName.length < 2 ||
        displayName.length > 60
      ) {
        return send(res, 400, {
          error: "الاسم الظاهر غير صالح"
        });
      }

      if (password.length < 12) {
        return send(res, 400, {
          error: "كلمة المرور يجب أن تكون 12 حرفًا على الأقل"
        });
      }

      if (!ALLOWED_ROLES.includes(role)) {
        return send(res, 400, {
          error: "الرتبة غير مسموحة"
        });
      }

      const email = username + "@fbi-command.local";

      const { data, error } =
        await admin.auth.admin.createUser({
          email,
          password,
          email_confirm: true,
          user_metadata: {
            username,
            display_name: displayName
          }
        });

      if (error || !data.user) {
        return send(res, 400, {
          error: "تعذر إنشاء الحساب. تحقق من الاسم."
        });
      }

      const profile = await getProfile(data.user.id);

      if (!profile) {
        await admin.auth.admin.deleteUser(data.user.id);

        return send(res, 500, {
          error: "تعذر إنشاء ملف العضو"
        });
      }

      const { data: updated, error: updateError } =
        await admin
          .from("profiles")
          .update({ role })
          .eq("id", data.user.id)
          .select("id,username,display_name,role")
          .single();

      if (updateError || !updated) {
        await admin.auth.admin.deleteUser(data.user.id);

        return send(res, 500, {
          error: "تعذر تعيين صلاحية العضو"
        });
      }

      return send(res, 201, {
        message: "تم إنشاء الحساب",
        user: updated
      });
    }

    return send(res, 404, {
      error: "الصفحة غير موجودة"
    });

  } catch (error) {
    console.error("Request failed:", error.message);

    if (!res.headersSent) {
      return send(res, 500, {
        error: "حدث خطأ في الخادم"
      });
    }
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log("FBI COMMAND v2.2.0 running on port " + PORT);
});
