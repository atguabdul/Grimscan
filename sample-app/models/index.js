// Fake models so the code reads like a real app. Mongoose, Sequelize,
// Prisma, Knex and a raw pg pool are all represented.
const mongoose = require('mongoose');
const { Sequelize } = require('sequelize');
const { PrismaClient } = require('@prisma/client');

exports.Order = mongoose.model('Order', new mongoose.Schema({ owner: String, total: Number }));
exports.Product = mongoose.model('Product', new mongoose.Schema({ name: String }));
exports.Note = mongoose.model('Note', new mongoose.Schema({ owner: String, text: String }));
exports.Project = mongoose.model('Project', new mongoose.Schema({ owner: String, archived: Boolean }));
exports.Task = mongoose.model('Task', new mongoose.Schema({ owner: String, project: String, status: String }));
exports.User = mongoose.model('User', new mongoose.Schema({ email: String, role: String }));
const sequelize = new Sequelize(process.env.DATABASE_URL);
exports.Invoice = sequelize.define('Invoice', {});
exports.Transaction = sequelize.define('Transaction', {});
exports.Card = sequelize.define('Card', {});
exports.sequelize = sequelize;
exports.prisma = new PrismaClient();
exports.db = require('knex')({ client: 'pg' });
exports.dataSource = new (require('typeorm').DataSource)({ type: 'postgres' });
exports.pool = new (require('pg').Pool)();
