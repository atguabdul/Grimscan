function writes(req, request, account) {
  const data = request.body;
  // ruleid: mass-assignment-request-body-to-model
  Account.create(req.body);
  // ruleid: mass-assignment-request-body-to-model
  new Account(data);
  // ruleid: mass-assignment-request-body-to-model
  Account.build({ ...req.body });
  // ruleid: mass-assignment-request-body-to-model
  Account.insertMany(request.body);
  // ruleid: mass-assignment-request-body-to-model
  Account.update(data, { where: { id } });
  // ruleid: mass-assignment-request-body-to-model
  Account.update(query, req.body);
  // ruleid: mass-assignment-request-body-to-model
  Account.findByIdAndUpdate(id, data);
  // ruleid: mass-assignment-request-body-to-model
  Account.findOneAndUpdate(query, request.body);
  // ruleid: mass-assignment-request-body-to-model
  Account.updateOne(query, { $set: req.body });
  // ruleid: mass-assignment-request-body-to-model
  Account.updateMany(query, { ...data });
  // ruleid: mass-assignment-request-body-to-model
  Object.assign(account, data);
  // ruleid: mass-assignment-request-body-to-model
  account.set(req.body);
  // ruleid: mass-assignment-request-body-to-model
  _.merge(account, defaults, request.body);
  // ruleid: mass-assignment-request-body-to-model
  _.extend(account, data);
  // ruleid: mass-assignment-request-body-to-model
  _.assign(account, req.body);

  // ok: mass-assignment-request-body-to-model
  Account.create(req.body.name);
  // ok: mass-assignment-request-body-to-model
  Account.build({ name: data.name });
  // ok: mass-assignment-request-body-to-model
  Account.create(_.pick(req.body, ['name']));
  // ok: mass-assignment-request-body-to-model
  Account.create(schema.parse(req.body));
  const result = schema.validate(request.body);
  // ok: mass-assignment-request-body-to-model
  Account.create(result.value);
  // ok: mass-assignment-request-body-to-model
  Account.create(matchedData(req));
  // ok: mass-assignment-request-body-to-model
  Account.create(plainToInstance(AccountDto, data, { excludeExtraneousValues: true }));
  // ok: mass-assignment-request-body-to-model
  Account.updateOne(req.body, { active: false });
  const { name, email } = req.body;
  // ok: mass-assignment-request-body-to-model
  Account.create({ name, email });
}
