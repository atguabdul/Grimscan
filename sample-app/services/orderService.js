const { Order } = require('../models');

// Called from routes/cards.js #18 with an id straight from the URL.
exports.getById = (id) => Order.findById(id);

exports.getForUser = (id, userId) => Order.findOne({ _id: id, owner: userId });
