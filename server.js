const express = require('express');
const path = require('path');
const app = express();
const PORT = 3112;

app.use(express.static(path.join(__dirname, 'public')));

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`SEMBUNYI running at http://localhost:${PORT}`);
});
