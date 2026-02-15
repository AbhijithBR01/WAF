const mongoose = require('mongoose');
const blacklistSchema = new mongoose.Schema({
    ip: { type: String, unique: true },
    reason: String,
    bannedAt: { type: Date, default: Date.now }
});
module.exports = mongoose.model('Blacklist', blacklistSchema);