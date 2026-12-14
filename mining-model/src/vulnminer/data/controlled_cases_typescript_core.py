"""Casos controlados curados de microservicios TypeScript (NestJS, Express, Fastify y Koa) sin fugas léxicas.

Diseño auditado (mismas reglas que `controlled_cases.py`):
  1. Cero bucles de plantillas clónicas: cada caso usa un framework, ORM/driver (TypeORM, Prisma,
     Mongoose, Sequelize, knex, `pg`) y dominio de negocio distinto (facturación, clínicas, flotas,
     LMS, IoT, RR. HH., seguros, retail, viajes...).
  2. Nombres de archivos, funciones, variables, literales y `origin_unit` 100% neutros (de producción):
     no se emplea vocabulario que delate la etiqueta y los fragmentos no llevan comentarios.
  3. Pares contrastivos (positivos y controles del mismo dominio) comparten `origin_unit` para que
     Union-Find los mantenga en la misma partición; cada control reestructura el flujo (guardas,
     consultas acotadas, parametrización) para no ser eliminado como casi-duplicado (Jaccard >= 0.80).
  4. Etiquetas honestas: cada positivo contiene la debilidad indicada por su CWE y cada control
     está libre de las debilidades modeladas (sin secretos embebidos ni SQL concatenado incidental).
"""

from __future__ import annotations

from vulnminer.data.controlled_cases import ControlledRecord

_LANG = "typescript"
_SRC = "source_code"


def _ts_bola_cases() -> list[ControlledRecord]:
    """Casos de API1:2023 + A01:2025 (CWE-639) en TypeScript y controles con verificación de pertenencia."""
    raw = [
        (_LANG, _SRC, "ts_svc_invoices", "billing-service/src/invoices/invoices.controller.ts", 1, "CWE-639", "A01:2025", "API1:2023", "bola_nest_param_lookup",
         ("@Get(':invoiceId')\n"
          "@UseGuards(JwtAuthGuard)\n"
          "async findOne(\n"
          "  @Param('invoiceId', ParseUUIDPipe) invoiceId: string,\n"
          "  @CurrentUser() user: JwtPayload,\n"
          "): Promise<InvoiceDto> {\n"
          "  const invoice = await this.invoiceRepo.findOne({ where: { id: invoiceId }, relations: ['lines'] });\n"
          "  if (!invoice) {\n"
          "    throw new NotFoundException('Invoice not found');\n"
          "  }\n"
          "  return InvoiceDto.fromEntity(invoice);\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_clinic_visits", "clinic-api/src/routes/visits.ts", 1, "CWE-639", "A01:2025", "API1:2023", "bola_express_prisma_list",
         ("router.get('/patients/:patientId/visits', requireAuth, async (req: Request, res: Response) => {\n"
          "  const visits = await prisma.visit.findMany({\n"
          "    where: { patientId: req.params.patientId },\n"
          "    include: { diagnoses: true, prescriptions: true },\n"
          "    orderBy: { scheduledAt: 'desc' },\n"
          "  });\n"
          "  res.json(visits);\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_fleet_vehicles", "fleet-tracker/src/routes/vehicles.ts", 1, "CWE-639", "A01:2025", "API1:2023", "bola_fastify_knex_update",
         ("app.patch<{ Params: { vehicleId: string }; Body: GeofenceBody }>(\n"
          "  '/vehicles/:vehicleId/geofence',\n"
          "  { preHandler: app.authenticate },\n"
          "  async (request, reply) => {\n"
          "    const { vehicleId } = request.params;\n"
          "    await knex('vehicles')\n"
          "      .where({ id: vehicleId })\n"
          "      .update({ geofence: JSON.stringify(request.body.polygon) });\n"
          "    return reply.code(204).send();\n"
          "  },\n"
          ");\n")),
        (_LANG, _SRC, "ts_svc_lms_submissions", "lms-platform/src/submissions/router.ts", 1, "CWE-639", "A01:2025", "API1:2023", "bola_koa_mongoose_findbyid",
         ("router.get('/courses/:courseId/submissions/:submissionId', authenticate, async (ctx: Context) => {\n"
          "  const submission = await Submission.findById(ctx.params.submissionId).populate('grader').lean();\n"
          "  if (!submission) {\n"
          "    ctx.throw(404, 'Submission not found');\n"
          "  }\n"
          "  ctx.body = {\n"
          "    score: submission.score,\n"
          "    feedback: submission.feedback,\n"
          "    files: submission.attachments,\n"
          "  };\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_iot_devices", "iot-hub/src/devices/devices.controller.ts", 1, "CWE-639", "A01:2025", "API1:2023", "bola_nest_sequelize_update",
         ("@Put(':serial/firmware-channel')\n"
          "@UseGuards(JwtAuthGuard)\n"
          "async changeChannel(@Param('serial') serial: string, @Body() dto: ChannelDto): Promise<DeviceView> {\n"
          "  const device = await this.deviceModel.findOne({ where: { serialNumber: serial } });\n"
          "  if (!device) {\n"
          "    throw new NotFoundException(`Device ${serial} not registered`);\n"
          "  }\n"
          "  device.firmwareChannel = dto.channel;\n"
          "  await device.save();\n"
          "  return { serial, channel: device.firmwareChannel };\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_hr_payslips", "hr-portal/src/payslips/handler.ts", 1, "CWE-639", "A01:2025", "API1:2023", "bola_query_param_employee",
         ("export async function downloadPayslip(req: Request, res: Response): Promise<void> {\n"
          "  const employeeId = Number(req.query.employeeId);\n"
          "  const { rows } = await pool.query(\n"
          "    'SELECT period, gross_amount, net_amount, bank_account FROM payslips WHERE employee_id = $1 ORDER BY period DESC LIMIT 1',\n"
          "    [employeeId],\n"
          "  );\n"
          "  if (rows.length === 0) {\n"
          "    res.status(404).end();\n"
          "    return;\n"
          "  }\n"
          "  res.json(rows[0]);\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_travel_bookings", "travel-api/src/bookings/bookings.controller.ts", 1, "CWE-639", "A01:2025", "API1:2023", "bola_nest_prisma_cancel",
         ("@Delete(':bookingRef')\n"
          "@HttpCode(204)\n"
          "async cancel(@Param('bookingRef') bookingRef: string, @Req() req: Request & { user: UserClaims }): Promise<void> {\n"
          "  const booking = await this.prisma.booking.findUnique({ where: { reference: bookingRef } });\n"
          "  if (!booking) throw new NotFoundException();\n"
          "  await this.prisma.booking.update({\n"
          "    where: { id: booking.id },\n"
          "    data: { status: 'CANCELLED', cancelledAt: new Date() },\n"
          "  });\n"
          "  await this.refunds.enqueue(booking.id, booking.totalCents);\n"
          "}\n")),

        (_LANG, _SRC, "ts_svc_invoices", "billing-service/src/invoices/invoices.service.ts", 0, "NONE", "", "", "control_owner_compare_forbidden",
         ("async getInvoiceForCustomer(invoiceId: string, user: JwtPayload): Promise<Invoice> {\n"
          "  const invoice = await this.invoiceRepo\n"
          "    .createQueryBuilder('inv')\n"
          "    .leftJoinAndSelect('inv.lines', 'line')\n"
          "    .where('inv.id = :invoiceId', { invoiceId })\n"
          "    .getOne();\n"
          "  if (!invoice) {\n"
          "    throw new NotFoundException();\n"
          "  }\n"
          "  if (invoice.customerId !== user.sub) {\n"
          "    throw new ForbiddenException('Invoice belongs to another account');\n"
          "  }\n"
          "  return invoice;\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_clinic_visits", "clinic-api/src/handlers/own-visits.ts", 0, "NONE", "", "", "control_prisma_scoped_patient",
         ("export const listOwnVisits: RequestHandler = async (req, res, next) => {\n"
          "  try {\n"
          "    const account = res.locals.account as AuthAccount;\n"
          "    const patient = await prisma.patient.findFirst({\n"
          "      where: { id: req.params.patientId, userAccountId: account.id },\n"
          "      select: { id: true },\n"
          "    });\n"
          "    if (!patient) {\n"
          "      return res.status(404).json({ message: 'Patient not found' });\n"
          "    }\n"
          "    const visits = await prisma.visit.findMany({ where: { patientId: patient.id }, take: 50 });\n"
          "    return res.json(visits.map(toVisitSummary));\n"
          "  } catch (err) {\n"
          "    next(err);\n"
          "  }\n"
          "};\n")),
        (_LANG, _SRC, "ts_svc_fleet_vehicles", "fleet-tracker/src/handlers/geofence.ts", 0, "NONE", "", "", "control_knex_fleet_scoped",
         ("export async function updateGeofence(\n"
          "  request: FastifyRequest<{ Params: VehicleParams; Body: GeofenceBody }>,\n"
          "  reply: FastifyReply,\n"
          ") {\n"
          "  const operator = request.user as OperatorClaims;\n"
          "  const affected = await knex('vehicles')\n"
          "    .where('id', request.params.vehicleId)\n"
          "    .andWhere('fleet_id', operator.fleetId)\n"
          "    .update({ geofence: JSON.stringify(request.body.polygon), updated_by: operator.sub });\n"
          "  if (affected === 0) {\n"
          "    return reply.code(404).send({ error: 'Vehicle not found in fleet' });\n"
          "  }\n"
          "  return reply.code(204).send();\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_lms_submissions", "lms-platform/src/submissions/read.ts", 0, "NONE", "", "", "control_mongoose_filter_by_learner",
         ("router.get('/courses/:courseId/submissions/:submissionId', authenticate, async (ctx: Context) => {\n"
          "  const learner = ctx.state.user as LearnerToken;\n"
          "  const isInstructor = await Course.exists({ _id: ctx.params.courseId, instructors: learner.sub });\n"
          "  const filter: FilterQuery<SubmissionDoc> = { _id: ctx.params.submissionId, course: ctx.params.courseId };\n"
          "  if (!isInstructor) {\n"
          "    filter.student = learner.sub;\n"
          "  }\n"
          "  const submission = await Submission.findOne(filter).select('score feedback').lean();\n"
          "  ctx.assert(submission, 404, 'Submission not found');\n"
          "  ctx.body = submission;\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_iot_devices", "iot-hub/src/devices/device-ownership.guard.ts", 0, "NONE", "", "", "control_nest_ownership_guard",
         ("@Injectable()\n"
          "export class DeviceOwnershipGuard implements CanActivate {\n"
          "  constructor(@InjectModel(Device) private readonly deviceModel: typeof Device) {}\n"
          "\n"
          "  async canActivate(context: ExecutionContext): Promise<boolean> {\n"
          "    const req = context.switchToHttp().getRequest<AuthedRequest>();\n"
          "    const device = await this.deviceModel.findOne({\n"
          "      where: { serialNumber: req.params.serial, tenantId: req.user.tenantId },\n"
          "      attributes: ['id'],\n"
          "    });\n"
          "    if (!device) {\n"
          "      throw new ForbiddenException('Device not assigned to tenant');\n"
          "    }\n"
          "    return true;\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_hr_payslips", "hr-portal/src/payslips/current.ts", 0, "NONE", "", "", "control_role_or_self_payslip",
         ("export async function currentPayslip(req: AuthenticatedRequest, res: Response): Promise<void> {\n"
          "  const requested = req.query.employeeId ? Number(req.query.employeeId) : req.auth.employeeId;\n"
          "  const canViewOthers = req.auth.roles.includes('hr_admin');\n"
          "  if (requested !== req.auth.employeeId && !canViewOthers) {\n"
          "    res.status(403).json({ message: 'Not allowed' });\n"
          "    return;\n"
          "  }\n"
          "  const result = await pool.query<PayslipRow>(\n"
          "    'SELECT period, net_amount FROM payslips WHERE employee_id = $1 ORDER BY period DESC LIMIT 1',\n"
          "    [requested],\n"
          "  );\n"
          "  res.json(result.rows[0] ?? null);\n"
          "}\n")),
    ]
    return [ControlledRecord(*r) for r in raw]


def _ts_path_traversal_cases() -> list[ControlledRecord]:
    """Casos de A01:2025 (CWE-22) en TypeScript y controles con normalización y listas permitidas."""
    raw = [
        (_LANG, _SRC, "ts_svc_report_exports", "reporting-service/src/routes/exports.ts", 1, "CWE-22", "A01:2025", "", "path_traversal_express_download",
         ("const EXPORT_ROOT = '/var/app/exports';\n"
          "\n"
          "router.get('/exports/download', requireAuth, (req: Request, res: Response) => {\n"
          "  const fileName = String(req.query.file ?? '');\n"
          "  const fullPath = path.join(EXPORT_ROOT, fileName);\n"
          "  res.download(fullPath, (err) => {\n"
          "    if (err) res.status(404).json({ message: 'Export not available' });\n"
          "  });\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_claim_letters", "insurance-claims/src/documents/documents.controller.ts", 1, "CWE-22", "A01:2025", "", "path_traversal_nest_stream",
         ("@Get('letter-templates/:name')\n"
          "@UseGuards(JwtAuthGuard)\n"
          "async template(\n"
          "  @Param('name') name: string,\n"
          "  @Res({ passthrough: true }) res: Response,\n"
          "): Promise<StreamableFile> {\n"
          "  const templatesDir = this.config.get<string>('TEMPLATES_DIR');\n"
          "  const filePath = `${templatesDir}/${name}`;\n"
          "  res.set({ 'Content-Disposition': `inline; filename=\"${name}\"` });\n"
          "  return new StreamableFile(createReadStream(filePath));\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_catalog_media", "retail-catalog/src/media/upload.ts", 1, "CWE-22", "A01:2025", "", "path_traversal_koa_upload_write",
         ("router.post('/products/:sku/images', authenticate, async (ctx: Context) => {\n"
          "  const file = ctx.request.files?.image as formidable.File;\n"
          "  const target = path.join(MEDIA_DIR, ctx.params.sku, file.originalFilename ?? 'image.jpg');\n"
          "  await fs.promises.mkdir(path.dirname(target), { recursive: true });\n"
          "  await fs.promises.copyFile(file.filepath, target);\n"
          "  ctx.status = 201;\n"
          "  ctx.body = { url: `/media/${ctx.params.sku}/${file.originalFilename}` };\n"
          "});\n")),

        (_LANG, _SRC, "ts_svc_report_exports", "reporting-service/src/routes/export-files.ts", 0, "NONE", "", "", "control_resolve_startswith_root",
         ("const EXPORT_ROOT = path.resolve(process.env.EXPORT_DIR ?? '/var/app/exports');\n"
          "\n"
          "export function resolveExportPath(requested: string): string | null {\n"
          "  const candidate = path.resolve(EXPORT_ROOT, requested);\n"
          "  if (!candidate.startsWith(EXPORT_ROOT + path.sep)) {\n"
          "    return null;\n"
          "  }\n"
          "  return candidate;\n"
          "}\n"
          "\n"
          "router.get('/exports/download', requireAuth, (req: Request, res: Response) => {\n"
          "  const target = resolveExportPath(String(req.query.file ?? ''));\n"
          "  if (!target || !fs.existsSync(target)) {\n"
          "    return res.status(404).json({ message: 'Export not available' });\n"
          "  }\n"
          "  return res.sendFile(target);\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_claim_letters", "insurance-claims/src/documents/templates.controller.ts", 0, "NONE", "", "", "control_basename_allowlist",
         ("private static readonly ALLOWED_TEMPLATES = new Set(['denial-letter.pdf', 'approval-letter.pdf', 'adjuster-summary.pdf']);\n"
          "\n"
          "@Get('letter-templates/:name')\n"
          "@UseGuards(JwtAuthGuard)\n"
          "getTemplate(@Param('name') name: string): StreamableFile {\n"
          "  const fileName = path.basename(name);\n"
          "  if (!TemplatesController.ALLOWED_TEMPLATES.has(fileName)) {\n"
          "    throw new NotFoundException('Unknown template');\n"
          "  }\n"
          "  const dir = this.config.getOrThrow<string>('TEMPLATES_DIR');\n"
          "  return new StreamableFile(createReadStream(path.join(dir, fileName)), { type: 'application/pdf' });\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_catalog_media", "retail-catalog/src/media/store-image.ts", 0, "NONE", "", "", "control_generated_filename",
         ("const SKU_PATTERN = /^[A-Z0-9-]{4,20}$/;\n"
          "\n"
          "router.post('/products/:sku/images', authenticate, async (ctx: Context) => {\n"
          "  ctx.assert(SKU_PATTERN.exec(ctx.params.sku) !== null, 400, 'Invalid SKU');\n"
          "  const upload = ctx.request.files?.image as formidable.File;\n"
          "  const ext = upload.mimetype === 'image/png' ? '.png' : '.jpg';\n"
          "  const storedName = `${crypto.randomUUID()}${ext}`;\n"
          "  const dir = path.resolve(MEDIA_DIR, ctx.params.sku);\n"
          "  await fs.promises.mkdir(dir, { recursive: true });\n"
          "  await fs.promises.rename(upload.filepath, path.join(dir, storedName));\n"
          "  ctx.status = 201;\n"
          "  ctx.body = { url: `/media/${ctx.params.sku}/${storedName}` };\n"
          "});\n")),
    ]
    return [ControlledRecord(*r) for r in raw]


def _ts_auth_cases() -> list[ControlledRecord]:
    """Casos de A07:2025 + API2:2023 (CWE-287, CWE-306, CWE-347) en TypeScript y controles."""
    raw = [
        (_LANG, _SRC, "ts_svc_gateway_jwt", "api-gateway/src/middleware/auth.ts", 1, "CWE-347", "A07:2025", "API2:2023", "jwt_decode_as_verification",
         ("export function authenticate(req: Request, res: Response, next: NextFunction) {\n"
          "  const header = req.headers.authorization ?? '';\n"
          "  const token = header.replace(/^Bearer /, '');\n"
          "  const claims = jwt.decode(token) as JwtClaims | null;\n"
          "  if (!claims || !claims.sub) {\n"
          "    return res.status(401).json({ error: 'Unauthorized' });\n"
          "  }\n"
          "  req.user = { id: claims.sub, roles: claims.roles ?? [] };\n"
          "  next();\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_partner_jwt", "partner-api/src/auth/token.service.ts", 1, "CWE-347", "A07:2025", "API2:2023", "jwt_alg_none_ignore_exp",
         ("@Injectable()\n"
          "export class PartnerTokenService {\n"
          "  constructor(private readonly config: ConfigService) {}\n"
          "\n"
          "  parse(token: string): PartnerClaims {\n"
          "    const key = this.config.get<string>('PARTNER_JWT_KEY');\n"
          "    return jwt.verify(token, key, {\n"
          "      algorithms: ['none', 'HS256'],\n"
          "      ignoreExpiration: true,\n"
          "    }) as PartnerClaims;\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_storefront_login", "storefront/src/auth/login.route.ts", 1, "CWE-287", "A07:2025", "API2:2023", "plaintext_password_compare",
         ("router.post('/login', async (req: Request, res: Response) => {\n"
          "  const { email, password } = req.body as LoginBody;\n"
          "  const customer = await Customer.findOne({ where: { email: email.toLowerCase() } });\n"
          "  if (!customer || customer.password !== password) {\n"
          "    return res.status(401).json({ message: 'Invalid credentials' });\n"
          "  }\n"
          "  const token = await issueSessionToken(customer.id);\n"
          "  return res.json({ token, name: customer.fullName });\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_hr_admin", "hr-core/src/admin/employee-admin.controller.ts", 1, "CWE-306", "A07:2025", "API2:2023", "admin_route_without_guard",
         ("@Controller('admin/employees')\n"
          "export class EmployeeAdminController {\n"
          "  constructor(private readonly employees: EmployeesService) {}\n"
          "\n"
          "  @Post(':employeeId/terminate')\n"
          "  async terminate(@Param('employeeId', ParseIntPipe) employeeId: number, @Body() dto: TerminationDto) {\n"
          "    await this.employees.terminate(employeeId, dto.reason, dto.effectiveDate);\n"
          "    return { employeeId, status: 'terminated' };\n"
          "  }\n"
          "\n"
          "  @Delete(':employeeId/payroll-account')\n"
          "  async removePayroll(@Param('employeeId', ParseIntPipe) employeeId: number) {\n"
          "    return this.employees.detachPayrollAccount(employeeId);\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_clinic_identity", "clinic-portal/src/plugins/identity.ts", 1, "CWE-287", "A07:2025", "API2:2023", "identity_from_client_header",
         ("export default fp(async function identityPlugin(app: FastifyInstance) {\n"
          "  app.decorateRequest('patientId', null);\n"
          "  app.addHook('preHandler', async (request, reply) => {\n"
          "    const headerId = request.headers['x-user-id'];\n"
          "    if (typeof headerId !== 'string' || headerId.length === 0) {\n"
          "      return reply.code(401).send({ error: 'Missing identity' });\n"
          "    }\n"
          "    request.patientId = headerId;\n"
          "  });\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_payments_webhook", "checkout-service/src/webhooks/payments.ts", 1, "CWE-306", "A07:2025", "API2:2023", "webhook_without_signature",
         ("router.post('/webhooks/payments', async (ctx: Context) => {\n"
          "  const event = ctx.request.body as PaymentEvent;\n"
          "  if (event.type === 'payment.succeeded') {\n"
          "    await Order.updateOne(\n"
          "      { paymentIntentId: event.data.intentId },\n"
          "      { $set: { status: 'paid', paidAt: new Date() } },\n"
          "    );\n"
          "  }\n"
          "  if (event.type === 'payment.refunded') {\n"
          "    await Order.updateOne({ paymentIntentId: event.data.intentId }, { $set: { status: 'refunded' } });\n"
          "  }\n"
          "  ctx.status = 200;\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_lms_session", "lms-platform/src/middleware/session.ts", 1, "CWE-347", "A07:2025", "API2:2023", "jwt_error_ignored_fallback_decode",
         ("export function sessionFromCookie(req: Request, _res: Response, next: NextFunction) {\n"
          "  const raw = req.cookies['lms_session'];\n"
          "  jwt.verify(raw, process.env.LMS_JWT_SECRET as string, (err, decoded) => {\n"
          "    if (err) {\n"
          "      logger.warn({ err: err.message }, 'session token rejected');\n"
          "    }\n"
          "    req.learner = (decoded ?? jwt.decode(raw)) as LearnerClaims;\n"
          "    next();\n"
          "  });\n"
          "}\n")),

        (_LANG, _SRC, "ts_svc_gateway_jwt", "api-gateway/src/middleware/require-token.ts", 0, "NONE", "", "", "control_jwt_verify_rs256",
         ("const publicKey = fs.readFileSync(process.env.JWT_PUBLIC_KEY_PATH as string, 'utf8');\n"
          "\n"
          "export const requireToken: RequestHandler = (req, res, next) => {\n"
          "  const [scheme, token] = (req.get('authorization') ?? '').split(' ');\n"
          "  if (scheme !== 'Bearer' || !token) {\n"
          "    res.status(401).json({ error: 'Missing bearer token' });\n"
          "    return;\n"
          "  }\n"
          "  try {\n"
          "    const claims = jwt.verify(token, publicKey, {\n"
          "      algorithms: ['RS256'],\n"
          "      issuer: 'https://id.internal',\n"
          "      audience: 'gateway',\n"
          "    }) as JwtClaims;\n"
          "    res.locals.principal = { id: claims.sub, roles: claims.roles ?? [] };\n"
          "    next();\n"
          "  } catch {\n"
          "    res.status(401).json({ error: 'Invalid token' });\n"
          "  }\n"
          "};\n")),
        (_LANG, _SRC, "ts_svc_partner_jwt", "partner-api/src/auth/partner-jwt.strategy.ts", 0, "NONE", "", "", "control_jwtservice_verifyasync",
         ("@Injectable()\n"
          "export class PartnerJwtStrategy {\n"
          "  constructor(private readonly jwtService: JwtService, private readonly config: ConfigService) {}\n"
          "\n"
          "  async validate(rawToken: string): Promise<PartnerClaims> {\n"
          "    try {\n"
          "      const payload = await this.jwtService.verifyAsync<PartnerClaims>(rawToken, {\n"
          "        secret: this.config.getOrThrow<string>('PARTNER_JWT_KEY'),\n"
          "        algorithms: ['HS256'],\n"
          "        audience: 'partner-api',\n"
          "      });\n"
          "      if (!payload.partnerId) {\n"
          "        throw new UnauthorizedException('Token without partner scope');\n"
          "      }\n"
          "      return payload;\n"
          "    } catch {\n"
          "      throw new UnauthorizedException('Invalid partner token');\n"
          "    }\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_storefront_login", "storefront/src/auth/login.service.ts", 0, "NONE", "", "", "control_bcrypt_compare_login",
         ("export class LoginService {\n"
          "  constructor(private readonly customers: CustomerRepository, private readonly sessions: SessionIssuer) {}\n"
          "\n"
          "  async authenticate(email: string, password: string): Promise<SessionToken> {\n"
          "    const customer = await this.customers.findByEmail(email.trim().toLowerCase());\n"
          "    const hash = customer?.passwordHash ?? PLACEHOLDER_HASH;\n"
          "    const matches = await bcrypt.compare(password, hash);\n"
          "    if (!customer || !matches) {\n"
          "      throw new InvalidCredentialsError();\n"
          "    }\n"
          "    return this.sessions.issue(customer.id, { ttlSeconds: 900 });\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_hr_admin", "hr-core/src/admin/termination.controller.ts", 0, "NONE", "", "", "control_guarded_admin_route",
         ("@Controller('admin/employees')\n"
          "@UseGuards(JwtAuthGuard, RolesGuard)\n"
          "export class TerminationController {\n"
          "  constructor(private readonly employees: EmployeesService, private readonly audit: AuditTrail) {}\n"
          "\n"
          "  @Post(':employeeId/terminate')\n"
          "  @Roles(Role.HrAdmin)\n"
          "  async terminate(\n"
          "    @Param('employeeId', ParseIntPipe) employeeId: number,\n"
          "    @Body() dto: TerminationDto,\n"
          "    @CurrentUser() actor: StaffClaims,\n"
          "  ) {\n"
          "    await this.employees.terminate(employeeId, dto.reason, dto.effectiveDate);\n"
          "    await this.audit.record('employee.terminated', { employeeId, actor: actor.sub });\n"
          "    return { employeeId, status: 'terminated' };\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_clinic_identity", "clinic-portal/src/plugins/jwt-identity.ts", 0, "NONE", "", "", "control_fastify_jwtverify",
         ("export default fp(async function identityPlugin(app: FastifyInstance) {\n"
          "  await app.register(fastifyJwt, {\n"
          "    secret: { public: await readFile(app.config.JWT_PUBLIC_KEY_FILE, 'utf8') },\n"
          "    verify: { algorithms: ['RS256'], allowedIss: 'clinic-idp' },\n"
          "  });\n"
          "  app.addHook('onRequest', async (request, reply) => {\n"
          "    try {\n"
          "      const claims = await request.jwtVerify<PatientClaims>();\n"
          "      request.patientId = claims.sub;\n"
          "    } catch (err) {\n"
          "      request.log.info({ err }, 'token rejected');\n"
          "      return reply.code(401).send({ error: 'Authentication required' });\n"
          "    }\n"
          "  });\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_payments_webhook", "checkout-service/src/webhooks/signed-payments.ts", 0, "NONE", "", "", "control_hmac_timing_compare",
         ("router.post('/webhooks/payments', rawBody(), async (ctx: Context) => {\n"
          "  const signature = String(ctx.get('x-signature'));\n"
          "  const expected = createHmac('sha256', process.env.PAYMENTS_WEBHOOK_SECRET as string)\n"
          "    .update(ctx.state.rawBody as Buffer)\n"
          "    .digest();\n"
          "  const provided = Buffer.from(signature, 'hex');\n"
          "  if (provided.length !== expected.length || !timingSafeEqual(provided, expected)) {\n"
          "    ctx.throw(401, 'Signature mismatch');\n"
          "  }\n"
          "  const event = JSON.parse((ctx.state.rawBody as Buffer).toString('utf8')) as PaymentEvent;\n"
          "  await paymentEvents.apply(event);\n"
          "  ctx.status = 200;\n"
          "});\n")),
    ]
    return [ControlledRecord(*r) for r in raw]


def _ts_crypto_cases() -> list[ControlledRecord]:
    """Casos de A04:2025 (CWE-327, CWE-328, CWE-330, CWE-798) en TypeScript y controles."""
    raw = [
        (_LANG, _SRC, "ts_svc_gym_members", "gym-membership/src/members/members.service.ts", 1, "CWE-328", "A04:2025", "", "md5_password_hash",
         ("async register(dto: RegisterMemberDto): Promise<MemberView> {\n"
          "  const exists = await this.members.exist({ where: { email: dto.email } });\n"
          "  if (exists) {\n"
          "    throw new ConflictException('Email already registered');\n"
          "  }\n"
          "  const passwordHash = createHash('md5').update(dto.password).digest('hex');\n"
          "  const member = this.members.create({ email: dto.email, fullName: dto.fullName, passwordHash });\n"
          "  await this.members.save(member);\n"
          "  return { id: member.id, email: member.email };\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_policyholder_pii", "insurance-core/src/crypto/policyholder-cipher.ts", 1, "CWE-327", "A04:2025", "", "des_ecb_cipher",
         ("export class PolicyholderCipher {\n"
          "  constructor(private readonly key: Buffer) {}\n"
          "\n"
          "  encryptNationalId(nationalId: string): string {\n"
          "    const cipher = createCipheriv('des-ecb', this.key.subarray(0, 8), null);\n"
          "    return Buffer.concat([cipher.update(nationalId, 'utf8'), cipher.final()]).toString('base64');\n"
          "  }\n"
          "\n"
          "  decryptNationalId(payload: string): string {\n"
          "    const decipher = createDecipheriv('des-ecb', this.key.subarray(0, 8), null);\n"
          "    return Buffer.concat([decipher.update(Buffer.from(payload, 'base64')), decipher.final()]).toString('utf8');\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_banking_reset", "online-banking/src/routes/password-reset.ts", 1, "CWE-330", "A04:2025", "", "math_random_reset_token",
         ("router.post('/password-reset', async (req: Request, res: Response) => {\n"
          "  const user = await userRepo.findByEmail(req.body.email);\n"
          "  if (user) {\n"
          "    const resetToken = Math.random().toString(36).slice(2) + Date.now().toString(36);\n"
          "    await resetRepo.insert({ userId: user.id, token: resetToken, expiresAt: addMinutes(new Date(), 30) });\n"
          "    await mailer.send(user.email, 'Password reset', `${APP_URL}/reset?token=${resetToken}`);\n"
          "  }\n"
          "  res.status(202).json({ message: 'If the account exists, an email was sent' });\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_telehealth_otp", "telehealth/src/auth/otp.service.ts", 1, "CWE-330", "A04:2025", "", "math_random_otp",
         ("@Injectable()\n"
          "export class OtpService {\n"
          "  constructor(@InjectRedis() private readonly redis: Redis, private readonly sms: SmsGateway) {}\n"
          "\n"
          "  async sendLoginCode(phone: string): Promise<void> {\n"
          "    const code = Math.floor(100000 + Math.random() * 900000).toString();\n"
          "    await this.redis.set(`otp:${phone}`, code, 'EX', 300);\n"
          "    await this.sms.send(phone, `Your verification code is ${code}`);\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_travel_signing", "travel-api/src/auth/auth.module.ts", 1, "CWE-798", "A04:2025", "", "hardcoded_jwt_secret",
         ("@Module({\n"
          "  imports: [\n"
          "    PassportModule,\n"
          "    JwtModule.register({\n"
          "      secret: 'tr4v3l-pl4tf0rm-2024-signing-key',\n"
          "      signOptions: { expiresIn: '7d', issuer: 'travel-api' },\n"
          "    }),\n"
          "    UsersModule,\n"
          "  ],\n"
          "  providers: [AuthService, JwtStrategy],\n"
          "  controllers: [AuthController],\n"
          "})\n"
          "export class AuthModule {}\n")),
        (_LANG, _SRC, "ts_svc_shipping_datasource", "shipping-service/src/data-source.ts", 1, "CWE-798", "A04:2025", "", "hardcoded_db_password",
         ("export const AppDataSource = new DataSource({\n"
          "  type: 'postgres',\n"
          "  host: 'db.logistics.internal',\n"
          "  port: 5432,\n"
          "  username: 'shipping_app',\n"
          "  password: 'Sh1pp1ng#2024!',\n"
          "  database: 'shipments',\n"
          "  entities: [Shipment, Carrier, TrackingEvent],\n"
          "  migrations: ['dist/migrations/*.js'],\n"
          "  synchronize: false,\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_geocoding", "delivery-routing/src/clients/geocoder.ts", 1, "CWE-798", "A04:2025", "", "hardcoded_api_key",
         ("const http = axios.create({\n"
          "  baseURL: 'https://api.maps-provider.io/v2',\n"
          "  timeout: 5000,\n"
          "  headers: { 'X-Api-Key': 'mpk_live_9f2c7a41d8e04b6aa3c5e1f07b92d6c4' },\n"
          "});\n"
          "\n"
          "export async function geocodeAddress(address: string): Promise<Coordinates> {\n"
          "  const { data } = await http.get<GeocodeResponse>('/geocode', { params: { q: address } });\n"
          "  const [first] = data.results;\n"
          "  return { lat: first.lat, lng: first.lng };\n"
          "}\n")),

        (_LANG, _SRC, "ts_svc_gym_members", "gym-membership/src/members/password-hasher.ts", 0, "NONE", "", "", "control_scrypt_salted_hash",
         ("const scryptAsync = promisify(scrypt) as (pwd: string, salt: Buffer, len: number) => Promise<Buffer>;\n"
          "\n"
          "export async function hashMemberPassword(plain: string): Promise<string> {\n"
          "  const salt = randomBytes(16);\n"
          "  const derived = await scryptAsync(plain, salt, 64);\n"
          "  return `${salt.toString('base64')}.${derived.toString('base64')}`;\n"
          "}\n"
          "\n"
          "export async function registerMember(repo: Repository<Member>, dto: RegisterMemberDto): Promise<number> {\n"
          "  const passwordHash = await hashMemberPassword(dto.password);\n"
          "  const saved = await repo.save(repo.create({ email: dto.email, fullName: dto.fullName, passwordHash }));\n"
          "  return saved.id;\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_policyholder_pii", "insurance-core/src/crypto/national-id-seal.ts", 0, "NONE", "", "", "control_aes256_gcm_random_iv",
         ("export function sealNationalId(nationalId: string, key: Buffer): string {\n"
          "  const iv = randomBytes(12);\n"
          "  const cipher = createCipheriv('aes-256-gcm', key, iv);\n"
          "  const encrypted = Buffer.concat([cipher.update(nationalId, 'utf8'), cipher.final()]);\n"
          "  const tag = cipher.getAuthTag();\n"
          "  return [iv, tag, encrypted].map((part) => part.toString('base64url')).join('.');\n"
          "}\n"
          "\n"
          "export function openNationalId(sealed: string, key: Buffer): string {\n"
          "  const [iv, tag, data] = sealed.split('.').map((part) => Buffer.from(part, 'base64url'));\n"
          "  const decipher = createDecipheriv('aes-256-gcm', key, iv);\n"
          "  decipher.setAuthTag(tag);\n"
          "  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_banking_reset", "online-banking/src/services/reset-tokens.ts", 0, "NONE", "", "", "control_randombytes_reset_digest",
         ("export async function startPasswordReset(email: string): Promise<void> {\n"
          "  const user = await userRepo.findByEmail(email);\n"
          "  if (!user) {\n"
          "    return;\n"
          "  }\n"
          "  const rawToken = randomBytes(32).toString('base64url');\n"
          "  const tokenDigest = createHash('sha256').update(rawToken).digest('hex');\n"
          "  await resetRepo.insert({ userId: user.id, tokenDigest, expiresAt: addMinutes(new Date(), 30) });\n"
          "  await mailer.send(user.email, 'Password reset', `${process.env.APP_URL}/reset?token=${rawToken}`);\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_telehealth_otp", "telehealth/src/auth/login-code.service.ts", 0, "NONE", "", "", "control_crypto_randomint_otp",
         ("@Injectable()\n"
          "export class LoginCodeService {\n"
          "  constructor(@InjectRedis() private readonly redis: Redis, private readonly sms: SmsGateway) {}\n"
          "\n"
          "  async issueCode(phone: string): Promise<void> {\n"
          "    const code = randomInt(0, 1_000_000).toString().padStart(6, '0');\n"
          "    const key = `otp:${phone}`;\n"
          "    await this.redis.multi().hset(key, { code, attempts: 0 }).expire(key, 300).exec();\n"
          "    await this.sms.send(phone, `Code: ${code}. Expires in 5 minutes.`);\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_travel_signing", "travel-api/src/auth/jwt-config.module.ts", 0, "NONE", "", "", "control_jwt_secret_from_config",
         ("@Module({\n"
          "  imports: [\n"
          "    UsersModule,\n"
          "    JwtModule.registerAsync({\n"
          "      imports: [ConfigModule],\n"
          "      inject: [ConfigService],\n"
          "      useFactory: (config: ConfigService): JwtModuleOptions => ({\n"
          "        secret: config.getOrThrow<string>('JWT_SIGNING_KEY'),\n"
          "        signOptions: { expiresIn: config.get<string>('JWT_TTL', '15m'), issuer: 'travel-api' },\n"
          "      }),\n"
          "    }),\n"
          "  ],\n"
          "  providers: [AuthService, JwtStrategy, RefreshTokenService],\n"
          "  exports: [AuthService],\n"
          "})\n"
          "export class AuthModule {}\n")),
        (_LANG, _SRC, "ts_svc_shipping_datasource", "shipping-service/src/database/data-source.ts", 0, "NONE", "", "", "control_datasource_from_env",
         ("function requireEnv(name: string): string {\n"
          "  const value = process.env[name];\n"
          "  if (!value) {\n"
          "    throw new Error(`Missing required environment variable ${name}`);\n"
          "  }\n"
          "  return value;\n"
          "}\n"
          "\n"
          "export const AppDataSource = new DataSource({\n"
          "  type: 'postgres',\n"
          "  url: requireEnv('SHIPMENTS_DATABASE_URL'),\n"
          "  ssl: { rejectUnauthorized: true, ca: readFileSync(requireEnv('PG_CA_PATH'), 'utf8') },\n"
          "  entities: [Shipment, Carrier, TrackingEvent],\n"
          "  migrations: ['dist/migrations/*.js'],\n"
          "});\n")),
    ]
    return [ControlledRecord(*r) for r in raw]


def _ts_injection_cases() -> list[ControlledRecord]:
    """Casos de A05:2025 (CWE-89, CWE-78, CWE-94, CWE-79) en TypeScript y controles parametrizados."""
    raw = [
        (_LANG, _SRC, "ts_svc_merchant_orders", "merchant-api/src/routes/orders-search.ts", 1, "CWE-89", "A05:2025", "", "sqli_pg_template_literal",
         ("router.get('/orders/search', requireAuth, async (req: Request, res: Response) => {\n"
          "  const status = String(req.query.status ?? 'open');\n"
          "  const sql = `SELECT id, reference, total_cents FROM orders\n"
          "    WHERE merchant_id = ${res.locals.merchantId} AND status = '${status}'\n"
          "    ORDER BY created_at DESC`;\n"
          "  const { rows } = await pool.query(sql);\n"
          "  res.json(rows);\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_claims_reports", "insurance-claims/src/reports/claims-report.service.ts", 1, "CWE-89", "A05:2025", "", "sqli_typeorm_query_string",
         ("@Injectable()\n"
          "export class ClaimsReportService {\n"
          "  constructor(private readonly dataSource: DataSource) {}\n"
          "\n"
          "  async claimsByAdjuster(adjusterCode: string, from: string): Promise<ClaimSummary[]> {\n"
          "    return this.dataSource.query(\n"
          "      `SELECT c.id, c.amount, c.state FROM claims c WHERE c.adjuster_code = '${adjusterCode}' AND c.opened_at >= '${from}'`,\n"
          "    );\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_fleet_trips", "fleet-tracker/src/trips/trips.repository.ts", 1, "CWE-89", "A05:2025", "", "sqli_querybuilder_where_interpolated",
         ("async findTrips(driverName: string, minKm: number): Promise<Trip[]> {\n"
          "  return this.tripRepo\n"
          "    .createQueryBuilder('trip')\n"
          "    .innerJoinAndSelect('trip.driver', 'driver')\n"
          "    .where(`driver.fullName LIKE '%${driverName}%'`)\n"
          "    .andWhere(`trip.distanceKm >= ${minKm}`)\n"
          "    .orderBy('trip.startedAt', 'DESC')\n"
          "    .getMany();\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_lms_gradebook", "lms-platform/src/courses/gradebook.controller.ts", 1, "CWE-89", "A05:2025", "", "sqli_prisma_raw_string",
         ("@Get(':courseId/gradebook')\n"
          "@UseGuards(JwtAuthGuard)\n"
          "async gradebook(@Param('courseId') courseId: string, @Query('sort') sortBy = 's.name'): Promise<GradeRow[]> {\n"
          "  const sql = `SELECT s.name, e.final_grade FROM enrollments e\n"
          "    JOIN students s ON s.id = e.student_id\n"
          "    WHERE e.course_id = '${courseId}' ORDER BY ${sortBy}`;\n"
          "  return this.prisma.$queryRawUnsafe<GradeRow[]>(sql);\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_hr_directory", "hr-directory/src/handlers/department.ts", 1, "CWE-89", "A05:2025", "", "sqli_knex_raw_concat",
         ("export async function employeesByDepartment(req: Request, res: Response) {\n"
          "  const dept = req.query.department as string;\n"
          "  const result = await knex.raw(\n"
          "    \"SELECT id, full_name, job_title FROM employees WHERE department = '\" + dept + \"' AND active = true\",\n"
          "  );\n"
          "  res.json(result.rows);\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_iot_diagnostics", "iot-gateway/src/routes/diagnostics.ts", 1, "CWE-78", "A05:2025", "", "os_command_exec_template",
         ("router.post('/gateways/:id/diagnostics/ping', requireOperator, (req: Request, res: Response) => {\n"
          "  const host = req.body.host as string;\n"
          "  exec(`ping -c 4 ${host}`, { timeout: 10000 }, (error, stdout, stderr) => {\n"
          "    if (error) {\n"
          "      return res.status(500).json({ error: stderr });\n"
          "    }\n"
          "    res.json({ gatewayId: req.params.id, output: stdout });\n"
          "  });\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_pricing_rules", "pricing-engine/src/rules/rules.controller.ts", 1, "CWE-94", "A05:2025", "", "code_injection_new_function",
         ("@Post('rules/preview')\n"
          "@UseGuards(JwtAuthGuard)\n"
          "previewRule(@Body() dto: PricingRuleDto): PreviewResult {\n"
          "  const compute = new Function('cart', 'subtotal', `return ${dto.expression};`);\n"
          "  const discount = Number(compute(dto.sampleCart, dto.sampleCart.subtotal));\n"
          "  return { discount: Math.max(0, Math.min(discount, dto.sampleCart.subtotal)) };\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_analytics_formulas", "analytics-service/src/dashboards/metrics.router.ts", 1, "CWE-94", "A05:2025", "", "code_injection_eval_formula",
         ("router.post('/dashboards/:id/metrics/compute', authenticate, async (ctx: Context) => {\n"
          "  const { formula } = ctx.request.body as { formula: string };\n"
          "  const series = await metricsStore.load(ctx.params.id);\n"
          "  const values = series.map((point) => eval(formula.replace(/x/g, String(point.value))));\n"
          "  ctx.body = { dashboardId: ctx.params.id, values };\n"
          "});\n")),
        (_LANG, _SRC, "ts_svc_store_search", "storefront/src/routes/search.ts", 1, "CWE-79", "A05:2025", "", "xss_reflected_res_send",
         ("app.get('/store/search', async (req: Request, res: Response) => {\n"
          "  const term = String(req.query.q ?? '');\n"
          "  const products = await productIndex.search(term, { limit: 20 });\n"
          "  const items = products.map((p) => `<li>${p.name} - ${p.price}</li>`).join('');\n"
          "  res.send('<h1>Results for ' + req.query.q + '</h1><ul>' + items + '</ul>');\n"
          "});\n")),

        (_LANG, _SRC, "ts_svc_merchant_orders", "merchant-api/src/services/order-search.ts", 0, "NONE", "", "", "control_pg_positional_params",
         ("const SORTABLE = new Map([['created', 'created_at'], ['total', 'total_cents']]);\n"
          "\n"
          "export async function searchOrders(merchantId: number, filters: OrderFilters): Promise<OrderRow[]> {\n"
          "  const column = SORTABLE.get(filters.sort ?? 'created') ?? 'created_at';\n"
          "  const { rows } = await pool.query<OrderRow>(\n"
          "    `SELECT id, reference, total_cents FROM orders\n"
          "     WHERE merchant_id = $1 AND status = $2\n"
          "     ORDER BY ${column} DESC LIMIT $3`,\n"
          "    [merchantId, filters.status ?? 'open', Math.min(filters.limit ?? 50, 200)],\n"
          "  );\n"
          "  return rows;\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_claims_reports", "insurance-claims/src/reports/adjuster-report.service.ts", 0, "NONE", "", "", "control_typeorm_find_operators",
         ("@Injectable()\n"
          "export class AdjusterReportService {\n"
          "  constructor(@InjectRepository(Claim) private readonly claims: Repository<Claim>) {}\n"
          "\n"
          "  async claimsByAdjuster(query: AdjusterReportQuery): Promise<ClaimSummary[]> {\n"
          "    const rows = await this.claims.find({\n"
          "      select: { id: true, amount: true, state: true },\n"
          "      where: { adjusterCode: query.adjusterCode, openedAt: MoreThanOrEqual(new Date(query.from)) },\n"
          "      order: { openedAt: 'DESC' },\n"
          "      take: 500,\n"
          "    });\n"
          "    return rows.map((row) => ({ id: row.id, amount: Number(row.amount), state: row.state }));\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_fleet_trips", "fleet-tracker/src/trips/trips.controller.ts", 0, "NONE", "", "", "control_querybuilder_named_params",
         ("@Get('trips')\n"
          "async searchTrips(@Query() query: TripSearchDto): Promise<Trip[]> {\n"
          "  const qb = this.tripRepo.createQueryBuilder('trip').innerJoinAndSelect('trip.driver', 'driver');\n"
          "  if (query.driverName) {\n"
          "    qb.where('driver.fullName ILIKE :pattern', { pattern: `%${query.driverName}%` });\n"
          "  }\n"
          "  if (query.minKm !== undefined) {\n"
          "    qb.andWhere('trip.distanceKm >= :minKm', { minKm: query.minKm });\n"
          "  }\n"
          "  return qb.orderBy('trip.startedAt', 'DESC').take(100).getMany();\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_lms_gradebook", "lms-platform/src/courses/gradebook.service.ts", 0, "NONE", "", "", "control_prisma_tagged_template",
         ("async gradebook(courseId: string, order: 'name' | 'grade'): Promise<GradeRow[]> {\n"
          "  const rows = await this.prisma.$queryRaw<GradeRow[]>`\n"
          "    SELECT s.name, e.final_grade\n"
          "    FROM enrollments e JOIN students s ON s.id = e.student_id\n"
          "    WHERE e.course_id = ${courseId}::uuid\n"
          "  `;\n"
          "  const key = order === 'grade' ? 'final_grade' : 'name';\n"
          "  return rows.sort((a, b) => String(a[key]).localeCompare(String(b[key])));\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_hr_directory", "hr-directory/src/handlers/department-staff.ts", 0, "NONE", "", "", "control_knex_builder_validated",
         ("const departmentQuery = z.object({\n"
          "  department: z.string().min(2).max(40),\n"
          "  page: z.coerce.number().int().min(1).default(1),\n"
          "});\n"
          "\n"
          "export async function listDepartmentStaff(req: Request, res: Response) {\n"
          "  const { department, page } = departmentQuery.parse(req.query);\n"
          "  const staff = await knex('employees')\n"
          "    .select('id', 'full_name', 'job_title')\n"
          "    .where({ department, active: true })\n"
          "    .orderBy('full_name')\n"
          "    .limit(25)\n"
          "    .offset((page - 1) * 25);\n"
          "  res.json(staff);\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_iot_diagnostics", "iot-gateway/src/handlers/ping-target.ts", 0, "NONE", "", "", "control_execfile_arg_array",
         ("const execFileAsync = promisify(execFile);\n"
          "\n"
          "export async function pingTarget(req: Request, res: Response) {\n"
          "  const host = String(req.body.host ?? '');\n"
          "  if (isIP(host) === 0 && !REGISTERED_HOSTS.has(host)) {\n"
          "    return res.status(400).json({ error: 'Host not registered for diagnostics' });\n"
          "  }\n"
          "  try {\n"
          "    const { stdout } = await execFileAsync('ping', ['-c', '4', host], { timeout: 10_000 });\n"
          "    return res.json({ gatewayId: req.params.id, output: stdout });\n"
          "  } catch {\n"
          "    return res.status(502).json({ error: 'Target unreachable' });\n"
          "  }\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_pricing_rules", "pricing-engine/src/rules/rule-preview.controller.ts", 0, "NONE", "", "", "control_rule_handler_map",
         ("const RULE_HANDLERS: Record<RuleKind, (cart: CartSnapshot, value: number) => number> = {\n"
          "  percent_off: (cart, value) => (cart.subtotal * value) / 100,\n"
          "  amount_off: (_cart, value) => value,\n"
          "  free_shipping: (cart) => cart.shippingCost,\n"
          "};\n"
          "\n"
          "@Post('rules/preview')\n"
          "@UseGuards(JwtAuthGuard)\n"
          "previewRule(@Body() dto: PricingRuleDto): PreviewResult {\n"
          "  const handler = RULE_HANDLERS[dto.kind];\n"
          "  if (!handler) {\n"
          "    throw new UnprocessableEntityException(`Unsupported rule kind ${dto.kind}`);\n"
          "  }\n"
          "  const discount = handler(dto.sampleCart, dto.value);\n"
          "  return { discount: Math.max(0, Math.min(discount, dto.sampleCart.subtotal)) };\n"
          "}\n")),
        (_LANG, _SRC, "ts_svc_store_search", "storefront/src/routes/search-page.ts", 0, "NONE", "", "", "control_template_render_escaped",
         ("app.get('/store/search', async (req: Request, res: Response) => {\n"
          "  const term = String(req.query.q ?? '').slice(0, 100);\n"
          "  const products = await productIndex.search(term, { limit: 20 });\n"
          "  res.set('Content-Type', 'text/html; charset=utf-8');\n"
          "  res.render('search-results', {\n"
          "    term,\n"
          "    products: products.map((p) => ({ name: p.name, price: formatCurrency(p.price) })),\n"
          "  });\n"
          "});\n")),
    ]
    return [ControlledRecord(*r) for r in raw]


def get_typescript_core_records() -> list[ControlledRecord]:
    """Devuelve todos los casos controlados TypeScript (BOLA, path traversal, auth, cripto e inyección)."""
    return (
        _ts_bola_cases()
        + _ts_path_traversal_cases()
        + _ts_auth_cases()
        + _ts_crypto_cases()
        + _ts_injection_cases()
    )
