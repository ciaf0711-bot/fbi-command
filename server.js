
const http = require("http");
const fs = require("fs");
const path = require("path");
const { createClient } = require("@supabase/supabase-js");

const PORT = process.env.PORT || 3000;

if (!process.env.SUPABASE_URL || !process.env.SUPABASE_PUBLISHABLE_KEY) {
  console.error("Supabase environment variables are missing.");
  process.exit(1);
}

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_PUBLISHABLE_KEY
);

const server = http.createServer((req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");

  const filePath = path.join(__dirname, "index.html");

  fs.readFile(filePath, (err, content) => {
    if (err) {
      res.writeHead(500, {
        "Content-Type": "text/plain; charset=utf-8"
      });
      return res.end("Website loading error");
    }

    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8"
    });

    res.end(content);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log("FBI COMMAND is running on port " + PORT);
});
