// w14b fixture: intentionally vulnerable sample for a first-party CodeQL alert (owner-authored)
const express = require('express');
const { exec } = require('child_process');
const app = express();

app.get('/ping', (req, res) => {
  // js/command-line-injection
  exec('ping -c 1 ' + req.query.host, (err, stdout) => {
    res.send(stdout);
  });
});

app.get('/calc', (req, res) => {
  // js/code-injection
  res.send(String(eval(req.query.expr)));
});

app.get('/hello', (req, res) => {
  // js/reflected-xss
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

app.listen(3000);
// trigger
