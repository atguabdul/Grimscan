export const User = {
  findById: async (id) => ({ id }),
  findByIdAndUpdate: async (id, body) => ({ id, ...body }),
  findByIdAndDelete: async (id) => ({ id }),
};
