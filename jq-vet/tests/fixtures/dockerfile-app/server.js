const http = require("http");

http.createServer((req, res) => {
  res.writeHead(200, {"content-type": "text/plain"});
  res.end("hello from the sandbox\n");
}).listen(3000);
