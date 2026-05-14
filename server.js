const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const url = require("url");

const PORT = process.env.PORT || 3001;
const SAM_API_KEY = process.env.SAM_API_KEY || "";
const SAM_BASE = "https://api.sam.gov/opportunities/v2/search";

if (!SAM_API_KEY) {
  console.warn("WARNING: SAM_API_KEY environment variable is not set.");
}

const server = http.createServer((req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }

  if (req.url.startsWith("/sam")) {
    if (!SAM_API_KEY) {
      res.writeHead(500);
      res.end(JSON.stringify({ error: "SAM_API_KEY is not configured on the server." }));
      return;
    }
    const parsed = url.parse(req.url, true);
    const params = new URLSearchParams(parsed.query);
    // Inject the API key server-side — it never touches the browser
    params.set("api_key", SAM_API_KEY);
    const samUrl = `${SAM_BASE}?${params.toString()}`;
    console.log("Fetching:", samUrl.replace(/api_key=[^&]+/, "api_key=***"));
    https.get(samUrl, (samRes) => {
      res.writeHead(samRes.statusCode, { "Content-Type": "application/json" });
      samRes.pipe(res);
    }).on("error", (err) => {
      res.writeHead(502);
      res.end(JSON.stringify({ error: err.message }));
    });
    return;
  }

  // Serve the app for all other routes
  const filePath = path.join(__dirname, "index.html");
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(500); res.end("Could not load index.html"); return; }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(data);
  });
});

server.listen(PORT, () => {
  console.log("SAM.gov RFP Explorer running on port " + PORT);
});
