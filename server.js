
const http = require("http");
const fs = require("fs");
const path = require("path");
const { createClient } = require("@supabase/supabase-js");

const PORT = process.env.PORT || 3000;
const SUPABASE_URL = process.env.SUPABASE_URL;
const PUBLIC_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;
const SECRET_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!SUPABASE_URL || !PUBLIC_KEY || !SECRET_KEY) {
  console.error("Missing Supabase environment variables.");
  process.exit(1);
}

const authClient = createClient(SUPABASE_URL, PUBLIC_KEY, {
  auth: { persistSession: false, autoRefreshToken: false }
});

const admin = createClient(SUPABASE_URL, SECRET_KEY, {
  auth: { persistSession: false, autoRefreshToken: false }
});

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

  return error ? null : data;
}

const server = http.createServer(async (req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader(
    "Referrer-Policy",
    "strict-origin-when-cross-origin"
  );

  const requestUrl = new URL(req.url, "http://localhost");

  try {

    // الصفحة الرئيسية
    if (req.method === "GET" && requestUrl.pathname === "/") {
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

    // تسجيل الدخول بالبريد الحقيقي المرتبط باسم المستخدم
    if (req.method === "POST" && requestUrl.pathname === "/api/login") {
      const body = await readBody(req);

      const username = String(body.username || "")
        .trim()
        .toLowerCase();

      const password = String(body.password || "");

      if (!/^[a-z0-9._-]{3,24}$/.test(username) || !password) {
        return send(res, 400, {
          error: "تحقق من بيانات الدخول"
        });
      }

      const { data: profileData, error: profileError } = await admin
        .from("profiles")
        .select("id")
        .eq("username", username)
        .single();

      if (profileError || !profileData) {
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

      const { data, error } = await authClient.auth.signInWithPassword({
        email,
        password
      });

      if (error || !data.session) {
        return send(res, 401, {
          error: "اسم المستخدم أو كلمة المرور غير صحيحة"
        });
      }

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
    if (req.method === "GET" && requestUrl.pathname === "/api/me") {
      const user = await getUser(req);

      if (!user) {
        return send(res, 401, {
          error: "يلزم تسجيل الدخول"
        });
      }

      const profile = await getProfile(user.id);

      if (!profile) {
        return send(res, 404, {
          error: "الملف غير موجود"
        });
      }

      return send(res, 200, {
        user: profile
      });
    }

    // إنشاء حسابات جديدة للمالك فقط
    if (req.method === "POST" && requestUrl.pathname === "/api/admin/users") {
      const owner = await getUser(req);

      if (!owner) {
        return send(res, 401, {
          error: "يلزم تسجيل الدخول"
        });
      }

      const ownerProfile = await getProfile(owner.id);

      if (!ownerProfile || ownerProfile.role !== "OWNER") {
        return send(res, 403, {
          error: "هذه الصلاحية للمالك فقط"
        });
      }

      const body = await readBody(req);

      const username = String(body.username || "")
        .trim()
        .toLowerCase();

      const displayName = String(body.display_name || "").trim();
      const password = String(body.password || "");
      const role = String(body.role || "AGENT");

      if (!/^[a-z0-9._-]{3,24}$/.test(username)) {
        return send(res, 400, {
          error: "اسم المستخدم غير صالح"
        });
      }

      if (displayName.length < 2 || displayName.length > 60) {
        return send(res, 400, {
          error: "الاسم الظاهر غير صالح"
        });
      }

      if (password.length < 12) {
        return send(res, 400, {
          error: "كلمة المرور يجب أن تكون 12 حرفًا على الأقل"
        });
      }

      if (!["ADMIN", "SUPERVISOR", "AGENT"].includes(role)) {
        return send(res, 400, {
          error: "الرتبة غير مسموحة"
        });
      }

      const email = username + "@fbi-command.local";

      const { data, error } = await admin.auth.admin.createUser({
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
          error: "تعذر إنشاء الحساب"
        });
      }

      const profile = await getProfile(data.user.id);

      if (!profile) {
        await admin.auth.admin.deleteUser(data.user.id);

        return send(res, 500, {
          error: "تعذر إنشاء ملف العضو"
        });
      }

      const { data: updated, error: updateError } = await admin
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
  console.log("FBI COMMAND running on port " + PORT);
});
