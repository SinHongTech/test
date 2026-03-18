const express = require('express');
const db = require('../db')
const router =  express.Router();

router.get("/login", (req, res) => {
  res.render("login");
});

router.post("/add", async(req, res) => {

    const username = req.body.username;
    const email = req.body.email;
    // const {password} = req.body;
    
    if (!username) {
        return res.status(400).send("Username is required");
    }

    const [result] = await db.query("insert into users(username, email) values (?,?)", 
        [username, email]
    );

    res.json({ name : [username] , email : [email]})
    res.status(201).json({ ok: true});
    res.redirect("/")

})

module.exports = router;

