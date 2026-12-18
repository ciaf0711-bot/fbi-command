
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 3000;

const server = http.createServer((req, res) => {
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
