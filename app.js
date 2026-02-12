const bcrypt = require("bcryptjs");
const express = require('express');
const authRoutes = require('./auth.routes');


const app = express();
app.use(express.json());

app.use("/api/auth", require("./auth"));

app.listen(3000, () => {
  console.log('Server running on port 3000');
});
