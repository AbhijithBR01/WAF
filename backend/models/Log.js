const mongoose = require('mongoose');
const logSchema = new mongoose.Schema({
    ip: String,
    method: String,
    url: String,
    attackType: String,
    payload: String,
    timestamp: { type: Date, default: Date.now }
});
module.exports = mongoose.model('Log', logSchema);