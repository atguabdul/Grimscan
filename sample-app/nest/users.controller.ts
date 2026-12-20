import { Controller, Get, Post, Put, Param, Body } from '@nestjs/common';
import { Note, pool as db } from '../models';

@Controller('n/users')
export class UsersController {
  @Get(':id')
  async findOne(@Param('id') id: string) {
    return db.query(`SELECT * FROM users WHERE id = ${id}`); // VULN:sqli
  }

  @Post('search')
  async search(@Body() body: any) {
    return Note.find({ $where: body.where }); // VULN:nosqli
  }

  @Put(':id')
  async update(@Param('id') id: string, @Body() body: any) {
    return Note.findByIdAndUpdate(id, body, { new: true }); // KNOWN-MISS:missing-auth
  }
}
