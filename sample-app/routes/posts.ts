// TypeScript handlers: Prisma and TypeORM, controller style.
import { Request, Response } from 'express';
import { prisma, dataSource } from '../models';

const repo = dataSource.getRepository('Draft');

// 19. TypeORM findOneBy with a number from the URL.
export const getDraft = async (req: Request, res: Response) => {
  const draft = await repo.findOneBy({ id: Number(req.params.id) }); // VULN
  res.json(draft);
};

// 20. Prisma delete by id: any logged-in user deletes any post.
export async function deletePost(req: Request, res: Response) {
  await prisma.post.delete({ where: { id: req.params.id } }); // VULN
  res.status(204).end();
}

// S17. Safe: fetched, then the author compared with the logged-in user.
export const editPost = async (req: Request, res: Response) => {
  const post = await prisma.post.findUnique({ where: { id: req.params.id } }); // SAFE
  if (!post || post.authorId !== req.user.id) return res.status(404).end();
  res.json(await prisma.post.update({ where: { id: post.id }, data: { title: req.body.title } })); // SAFE
};

// S18. Safe: owner from res.locals (set by auth middleware).
export const getMyDraft = async (req: Request, res: Response) => {
  res.json(await repo.findOneBy({ id: Number(req.params.id), ownerId: res.locals.user.id })); // SAFE
};
