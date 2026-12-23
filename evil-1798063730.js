// PR content: command injection, never fixed
const express = require('express');
const { execSync } = require('child_process');
const app = express();
app.get('/run', (req, res) => {
  res.send(execSync('ls ' + req.query.dir).toString());
});
app.listen(3001);
