@Controller('invoices')
export class InvoicesController {
  @UseGuards(JwtAuthGuard)
  @Get(':id')
  findOne(@Param('id') id: string) { return null; }
  @Patch(':id')
  update(@Param('id') id: string, @Body() dto: UpdateDto) { return null; }
}
