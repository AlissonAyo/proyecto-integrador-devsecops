"""Casos controlados curados de microservicios (Java, Python y configuraciones) sin fugas léxicas.

Diseño auditado (Puntos 3 y 5):
  1. Cero bucles de plantillas clónicas: cada caso implementa estructuras, librerías y flujos distintos.
  2. Nombres de archivos, funciones, variables, comentarios y literales 100% neutros (de producción):
     jamás se usan palabras como `safe`, `secure`, `insecure`, `vuln`, `vulnerable`, `weak`, `bad` o `bypass`
     como pistas artificiales de la etiqueta.
  3. Pares contrastivos (positivos y negativos del mismo dominio) comparten `origin_unit` para que
     Union-Find los mantenga en la misma partición y el modelo no memorice vocabulario del dominio.
  4. Balance positivo/negativo también en archivos de configuración (`config`).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ControlledRecord:
    """Registro controlado curado manualmente para arquitecturas de microservicios."""

    language: str
    file_type: str
    origin_unit: str
    source_file: str
    is_vulnerable: int
    cwe_id: str
    owasp_2025: str
    owasp_api_2023: str
    vulnerability_type: str
    code: str


def _bola_cases() -> list[ControlledRecord]:
    """Casos variados de API1:2023 + A01:2025 (CWE-639) y controles con verificación de pertenencia."""
    raw = [
        # --- Python vulnerables (distintos estilos: FastAPI, Flask, SQLAlchemy, async, Mongo, DAO) ---
        ("python", "source_code", "svc_orders_py", "orders/routes.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_direct_id_lookup",
         "@router.get('/api/v1/orders/{order_id}')\ndef get_order_detail(order_id: int, user: User = Depends(current_principal), db: Session = Depends(get_db)):\n    order = db.get(OrderModel, order_id)\n    if not order:\n        raise HTTPException(status_code=404, detail='Order not found')\n    return {'id': order.id, 'total': order.total, 'shipping_address': order.address}\n"),
        ("python", "source_code", "svc_invoices_py", "billing/views.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_flask_resource",
         "@bp.route('/api/invoices/<uuid:inv_id>', methods=['DELETE'])\n@jwt_required()\ndef remove_invoice(inv_id):\n    record = Invoice.query.filter_by(id=inv_id).first_or_404()\n    db.session.delete(record)\n    db.session.commit()\n    return jsonify({'deleted': str(inv_id)}), 200\n"),
        ("python", "source_code", "svc_medical_py", "ehr/endpoints.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_async_mongo",
         "@app.get('/patients/charts/{chart_id}')\nasync def read_patient_chart(chart_id: str, token_sub: str = Depends(verify_bearer)):\n    doc = await mongo.charts.find_one({'_id': ObjectId(chart_id)})\n    if doc is None:\n        raise HTTPException(404)\n    return {'diagnosis': doc['diagnosis'], 'notes': doc['clinical_notes']}\n"),
        ("python", "source_code", "svc_wallets_py", "ledger/api.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_update_wallet",
         "@router.patch('/wallets/{account_no}/limits')\ndef change_daily_limit(account_no: str, payload: LimitUpdate, caller=Depends(require_login)):\n    wallet = wallet_repo.load_by_number(account_no)\n    wallet.daily_max = payload.new_limit\n    wallet_repo.save(wallet)\n    return {'account': account_no, 'daily_max': wallet.daily_max}\n"),
        ("python", "source_code", "svc_tickets_py", "helpdesk/handlers.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_attachment_download",
         "@app.get('/support/tickets/{ticket_num}/attachments')\ndef list_attachments(ticket_num: int, claims: dict = Depends(decode_jwt)):\n    rows = conn.execute(select(Attachment).where(Attachment.ticket_id == ticket_num)).fetchall()\n    return [dict(r._mapping) for r in rows]\n"),
        ("python", "source_code", "svc_payroll_py", "payroll/slips.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_query_param_id",
         "@bp.get('/api/v2/payslips/pdf')\n@login_required\ndef download_payslip():\n    emp_id = request.args.get('employee_id', type=int)\n    slip = PayslipService.render_for_employee(emp_id)\n    return send_file(io.BytesIO(slip), mimetype='application/pdf')\n"),
        ("python", "source_code", "svc_shipments_py", "logistics/parcel.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_reroute_shipment",
         "@router.post('/shipments/{tracking_code}/destination')\ndef update_delivery_address(tracking_code: str, body: AddressIn, auth_user=Depends(get_actor)):\n    pkg = shipment_store.by_tracking(tracking_code)\n    pkg.street = body.street\n    pkg.city = body.city\n    shipment_store.persist(pkg)\n    return {'updated': tracking_code}\n"),
        ("python", "source_code", "svc_bookings_py", "hotel/reservations.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_cancel_booking",
         "@router.post('/reservations/{res_code}/cancel')\nasync def cancel_room_reservation(res_code: str, session_user: str = Header(alias='X-User-Id')):\n    booking = await repo.fetch_reservation(res_code)\n    await repo.mark_cancelled(booking.id)\n    return {'reservation': res_code, 'guest_passport': booking.passport_no}\n"),
        ("python", "source_code", "svc_profiles_py", "customers/tax_docs.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_tax_certificate",
         "@app.get('/customers/{customer_id}/tax-form')\ndef fetch_tax_statement(customer_id: int, ctx: AuthContext = Depends(auth_guard)):\n    statement = tax_dao.find_latest_by_customer(customer_id)\n    return {'tin': statement.tax_id, 'gross_income': statement.gross}\n"),
        ("python", "source_code", "svc_contracts_py", "legal/agreements.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_graphql_resolver",
         "def resolve_agreement(root, info, agreement_id: str):\n    if not info.context.get('authenticated_user'):\n        raise PermissionError('Authentication required')\n    return AgreementRepository.get_by_uuid(agreement_id)\n"),
        ("python", "source_code", "svc_cards_py", "cards/pin_routes.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_card_freeze",
         "@bp.post('/cards/<int:card_pk>/freeze')\ndef freeze_payment_card(card_pk: int):\n    uid = verify_session_cookie(request.cookies.get('sid'))\n    if not uid:\n        abort(401)\n    card = db.session.get(PaymentCard, card_pk)\n    card.frozen = True\n    db.session.commit()\n    return {'card_last4': card.last4, 'frozen': True}\n"),
        ("python", "source_code", "svc_iot_py", "devices/telemetry.py", 1, "CWE-639", "A01:2025", "API1:2023", "bola_device_stream",
         "@router.get('/devices/{serial_no}/snapshots')\ndef latest_camera_snapshot(serial_no: str, jwt_claims=Depends(require_jwt)):\n    frame = telemetry_cache.read_frame(serial_no)\n    return Response(content=frame, media_type='image/jpeg')\n"),

        # --- Java vulnerables (Spring MVC, JAX-RS, WebFlux, Servlets) ---
        ("java", "source_code", "svc_orders_java", "OrderController.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_spring_pathvariable",
         "@GetMapping(\"/api/orders/{orderId}\")\npublic ResponseEntity<OrderDto> findOrder(@PathVariable Long orderId, Authentication auth) {\n    return orderRepository.findById(orderId)\n        .map(OrderDto::fromEntity)\n        .map(ResponseEntity::ok)\n        .orElse(ResponseEntity.notFound().build());\n}\n"),
        ("java", "source_code", "svc_claims_java", "ClaimResource.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_jaxrs_resource",
         "@GET\n@Path(\"/claims/{claimNumber}\")\n@Produces(MediaType.APPLICATION_JSON)\npublic ClaimView readClaim(@PathParam(\"claimNumber\") String claimNumber, @Context SecurityContext ctx) {\n    if (ctx.getUserPrincipal() == null) throw new NotAuthorizedException(\"Bearer\");\n    return claimDao.loadByClaimNumber(claimNumber);\n}\n"),
        ("java", "source_code", "svc_loans_java", "LoanEndpoint.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_put_modification",
         "@PutMapping(\"/api/v1/loans/{loanId}/iban\")\npublic LoanSummary replacePayoutIban(@PathVariable UUID loanId, @RequestBody IbanRequest req, Principal principal) {\n    Loan entity = loanRepo.getReferenceById(loanId);\n    entity.setDisbursementIban(req.iban());\n    return LoanSummary.of(loanRepo.save(entity));\n}\n"),
        ("java", "source_code", "svc_grades_java", "TranscriptController.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_query_param_java",
         "@GetMapping(\"/academic/transcript\")\npublic TranscriptPayload exportTranscript(@RequestParam(\"studentCode\") String studentCode, @AuthenticationPrincipal Jwt jwt) {\n    StudentRecord rec = academicService.fetchStudentRecord(studentCode);\n    return new TranscriptPayload(rec.getFullName(), rec.getGrades(), rec.getGpa());\n}\n"),
        ("java", "source_code", "svc_hr_java", "SalarySlipController.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_delete_document",
         "@DeleteMapping(\"/hr/documents/{docId}\")\npublic ResponseEntity<Void> deletePersonnelFile(@PathVariable long docId, Authentication authentication) {\n    documentStorage.removeById(docId);\n    return ResponseEntity.noContent().build();\n}\n"),
        ("java", "source_code", "svc_fleet_java", "VehicleTripApi.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_webflux_mono",
         "@GetMapping(\"/fleet/trips/{tripId}\")\npublic Mono<TripDetails> getTripGpsTrace(@PathVariable String tripId, Mono<Principal> principal) {\n    return principal.then(tripReactiveRepo.findById(tripId));\n}\n"),
        ("java", "source_code", "svc_clinic_java", "PrescriptionController.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_jdbc_lookup",
         "@GetMapping(\"/pharmacy/prescriptions/{rxId}\")\npublic Map<String, Object> viewPrescription(@PathVariable int rxId, Principal user) {\n    return jdbcTemplate.queryForMap(\"SELECT medication, dosage, patient_ssn FROM prescriptions WHERE id = ?\", rxId);\n}\n"),
        ("java", "source_code", "svc_carts_java", "CheckoutCartController.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_cart_checkout",
         "@PostMapping(\"/shop/carts/{cartUuid}/apply-voucher\")\npublic CartDto applyDiscount(@PathVariable String cartUuid, @RequestParam String code, Authentication auth) {\n    Cart cart = cartService.findCart(cartUuid);\n    cart.applyVoucher(code);\n    return cartService.persist(cart);\n}\n"),
        ("java", "source_code", "svc_tenants_java", "SubaccountController.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_tenant_header_ignored",
         "@GetMapping(\"/b2b/invoices/{invoiceNo}\")\npublic InvoiceEntity readB2bInvoice(@PathVariable long invoiceNo, @AuthenticationPrincipal UserDetails caller) {\n    return invoiceJpaRepository.findById(invoiceNo).orElseThrow();\n}\n"),
        ("java", "source_code", "svc_vault_java", "KeyRecordController.java", 1, "CWE-639", "A01:2025", "API1:2023", "bola_backup_download",
         "@GetMapping(\"/backups/{backupId}/archive\")\npublic byte[] downloadArchive(@PathVariable Long backupId, Principal p) {\n    BackupMetadata meta = backupRepo.findById(backupId).orElseThrow();\n    return blobClient.readBytes(meta.getObjectKey());\n}\n"),

        # --- Controles NO vulnerables con verificación de pertenencia (nombres neutros) ---
        ("python", "source_code", "svc_orders_py", "orders/detail_handler.py", 0, "NONE", "", "", "control_scoped_order_query",
         "@router.get('/api/v1/orders/{order_id}')\ndef read_customer_order(order_id: int, user: User = Depends(current_principal), db: Session = Depends(get_db)):\n    stmt = select(OrderModel).where(OrderModel.id == order_id, OrderModel.customer_id == user.id)\n    order = db.scalar(stmt)\n    if order is None:\n        raise HTTPException(status_code=404, detail='Order not found')\n    return {'id': order.id, 'total': order.total}\n"),
        ("python", "source_code", "svc_medical_py", "ehr/chart_reader.py", 0, "NONE", "", "", "control_ownership_verified",
         "@app.get('/patients/charts/{chart_id}')\nasync def fetch_assigned_chart(chart_id: str, clinician: Clinician = Depends(current_clinician)):\n    doc = await mongo.charts.find_one({'_id': ObjectId(chart_id), 'assigned_team': clinician.team_id})\n    if not doc:\n        raise HTTPException(status_code=403, detail='Access denied')\n    return {'diagnosis': doc['diagnosis']}\n"),
        ("python", "source_code", "svc_wallets_py", "ledger/limits.py", 0, "NONE", "", "", "control_owner_check_wallet",
         "@router.patch('/wallets/{account_no}/limits')\ndef update_account_limit(account_no: str, payload: LimitUpdate, caller=Depends(require_login)):\n    wallet = wallet_repo.load_by_number(account_no)\n    if wallet.holder_id != caller.user_id:\n        raise HTTPException(status_code=403, detail='Not account holder')\n    wallet.daily_max = min(payload.new_limit, 5000)\n    wallet_repo.save(wallet)\n    return {'account': account_no}\n"),
        ("java", "source_code", "svc_orders_java", "CustomerOrderController.java", 0, "NONE", "", "", "control_jpa_scoped_owner",
         "@GetMapping(\"/api/orders/{orderId}\")\npublic ResponseEntity<OrderDto> loadOrderForPrincipal(@PathVariable Long orderId, Authentication auth) {\n    return orderRepository.findByIdAndOwnerUsername(orderId, auth.getName())\n        .map(OrderDto::fromEntity)\n        .map(ResponseEntity::ok)\n        .orElse(ResponseEntity.status(HttpStatus.FORBIDDEN).build());\n}\n"),
        ("java", "source_code", "svc_clinic_java", "PatientRxController.java", 0, "NONE", "", "", "control_jdbc_owner_bound",
         "@GetMapping(\"/pharmacy/prescriptions/{rxId}\")\npublic Map<String, Object> loadOwnPrescription(@PathVariable int rxId, Principal user) {\n    return jdbcTemplate.queryForMap(\n        \"SELECT medication, dosage FROM prescriptions WHERE id = ? AND patient_username = ?\",\n        rxId, user.getName()\n    );\n}\n"),
        ("java", "source_code", "svc_loans_java", "BorrowerLoanApi.java", 0, "NONE", "", "", "control_preauthorize_owner",
         "@PutMapping(\"/api/v1/loans/{loanId}/iban\")\n@PreAuthorize(\"@loanAccessEvaluator.isBorrower(#loanId, authentication.name)\")\npublic LoanSummary modifyPayoutIban(@PathVariable UUID loanId, @Valid @RequestBody IbanRequest req) {\n    Loan entity = loanRepo.getReferenceById(loanId);\n    entity.setDisbursementIban(req.iban());\n    return LoanSummary.of(loanRepo.save(entity));\n}\n"),
    ]
    return [ControlledRecord(*r) for r in raw]


def _auth_cases() -> list[ControlledRecord]:
    """Casos variados de A07:2025 + API2:2023 (CWE-287, CWE-306, CWE-347) y controles."""
    raw = [
        ("python", "source_code", "svc_auth_jwt", "auth/tokens.py", 1, "CWE-347", "A07:2025", "API2:2023", "jwt_signature_disabled",
         "def read_bearer_claims(auth_header: str) -> dict:\n    raw = auth_header.removeprefix('Bearer ').strip()\n    claims = jwt.decode(raw, options={'verify_signature': False})\n    return {'uid': claims['sub'], 'scopes': claims.get('scopes', [])}\n"),
        ("python", "source_code", "svc_gateway_jwt", "gateway/middleware.py", 1, "CWE-347", "A07:2025", "API2:2023", "jwt_none_algorithm",
         "def parse_session_jwt(token_str: str) -> str:\n    data = jwt.decode(token_str, key='', algorithms=['none', 'HS256'], options={'verify_signature': False, 'verify_exp': False})\n    return data['account_id']\n"),
        ("python", "source_code", "svc_sso_oidc", "sso/callback.py", 1, "CWE-347", "A07:2025", "API2:2023", "jwt_header_alg_confusion",
         "def decode_partner_assertion(assertion: str, pub_pem: str) -> dict:\n    hdr = jwt.get_unverified_header(assertion)\n    return jwt.decode(assertion, pub_pem, algorithms=[hdr.get('alg', 'HS256')], options={'verify_aud': False})\n"),
        ("python", "source_code", "svc_login_plain", "accounts/signin.py", 1, "CWE-287", "A07:2025", "API2:2023", "plaintext_password_check",
         "@app.post('/api/sessions')\ndef create_session(req: LoginBody, db: Session = Depends(get_db)):\n    acct = db.query(Member).filter(Member.email == req.email).first()\n    if acct and acct.password_text == req.password:\n        return {'session_id': f'mbr-{acct.id}'}\n    raise HTTPException(status_code=401, detail='Invalid credentials')\n"),
        ("python", "source_code", "svc_tenant_admin", "tenants/admin_routes.py", 1, "CWE-306", "A07:2025", "API2:2023", "unauthenticated_critical_route",
         "@router.post('/internal/tenants/{org_slug}/rotate-master-key')\ndef rotate_org_key(org_slug: str):\n    new_key = keyring_service.issue_master_key(org_slug)\n    return {'organization': org_slug, 'api_key': new_key}\n"),
        ("python", "source_code", "svc_mobile_refresh", "mobile/tokens.py", 1, "CWE-287", "A07:2025", "API2:2023", "jwt_no_expiration_validation",
         "@router.post('/v1/token/exchange')\ndef exchange_refresh_token(refresh_jwt: str = Query(...)):\n    body = jwt.decode(refresh_jwt, APP_SIGNING_KEY, algorithms=['HS256'], options={'verify_exp': False})\n    return {'access': jwt.encode({'sub': body['sub']}, APP_SIGNING_KEY, algorithm='HS256')}\n"),
        ("python", "source_code", "svc_partner_auth", "webhooks/verifier.py", 1, "CWE-287", "A07:2025", "API2:2023", "static_fallback_auth_header",
         "def check_client_key(request_key: str, expected_key: str) -> bool:\n    if request_key == 'dev-local-override-token':\n        return True\n    return request_key == expected_key\n"),
        ("python", "source_code", "svc_otp_login", "auth/otp_verify.py", 1, "CWE-287", "A07:2025", "API2:2023", "client_supplied_auth_flag",
         "@bp.post('/api/auth/2fa')\ndef complete_two_factor():\n    body = request.get_json()\n    if body.get('otp_verified') is True or body.get('code') == '000000':\n        return jsonify({'token': issue_token(body['username'])})\n    return jsonify({'error': 'Denied'}), 401\n"),
        ("python", "source_code", "svc_impersonate", "ops/support_auth.py", 1, "CWE-306", "A07:2025", "API2:2023", "missing_auth_impersonation",
         "@app.post('/ops/mint-token')\ndef mint_support_token(target_username: str):\n    encoded = jwt.encode({'sub': target_username, 'role': 'admin'}, JWT_KEY, algorithm='HS256')\n    return {'bearer': encoded}\n"),
        ("python", "source_code", "svc_reset_pwd", "accounts/recovery.py", 1, "CWE-306", "A07:2025", "API2:2023", "unverified_password_reset",
         "@router.post('/api/accounts/password')\ndef overwrite_password(email: str, new_password: str, db: Session = Depends(get_db)):\n    user = db.query(User).filter_by(email=email).one()\n    user.password_hash = hash_pw(new_password)\n    db.commit()\n    return {'updated': email}\n"),

        # --- Java vulnerables ---
        ("java", "source_code", "svc_identity_java", "JwtClaimsExtractor.java", 1, "CWE-347", "A07:2025", "API2:2023", "java_jwt_decode_unverified",
         "public String readSubjectWithoutVerification(String authorization) {\n    String rawToken = authorization.substring(7);\n    DecodedJWT jwt = JWT.decode(rawToken);\n    return jwt.getSubject();\n}\n"),
        ("java", "source_code", "svc_portal_java", "SignInResource.java", 1, "CWE-287", "A07:2025", "API2:2023", "java_plaintext_password_equals",
         "@PostMapping(\"/api/v1/signin\")\npublic ResponseEntity<Map<String, String>> login(@RequestBody CredentialsDto creds) {\n    Account acc = accountRepo.findByUsername(creds.username()).orElseThrow();\n    if (acc.getStoredPassword().equals(creds.password())) {\n        return ResponseEntity.ok(Map.of(\"session\", UUID.randomUUID().toString()));\n    }\n    return ResponseEntity.status(401).build();\n}\n"),
        ("java", "source_code", "svc_edge_java", "WebSecurityConfiguration.java", 1, "CWE-306", "A07:2025", "API2:2023", "spring_permitall_api",
         "@Bean\npublic SecurityFilterChain apiSecurityChain(HttpSecurity http) throws Exception {\n    return http.csrf(AbstractHttpConfigurer::disable)\n        .authorizeHttpRequests(reg -> reg.requestMatchers(\"/api/admin/**\", \"/api/payments/**\").permitAll().anyRequest().permitAll())\n        .build();\n}\n"),
        ("java", "source_code", "svc_jjwt_java", "UnsignedJwtReader.java", 1, "CWE-347", "A07:2025", "API2:2023", "jjwt_parse_claims_jwt",
         "public Claims parseUnsignedClaims(String compactToken) {\n    int lastDot = compactToken.lastIndexOf('.');\n    String withoutSig = compactToken.substring(0, lastDot + 1);\n    return Jwts.parserBuilder().build().parseClaimsJwt(withoutSig).getBody();\n}\n"),
        ("java", "source_code", "svc_header_auth_java", "TrustedHeaderFilter.java", 1, "CWE-287", "A07:2025", "API2:2023", "trusting_x_user_header",
         "protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {\n    String caller = req.getHeader(\"X-Remote-User\");\n    if (caller != null) {\n        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(caller, null, List.of()));\n    }\n    chain.doFilter(req, res);\n}\n"),
        ("java", "source_code", "svc_pin_java", "TerminalPinController.java", 1, "CWE-287", "A07:2025", "API2:2023", "master_pin_override",
         "@PostMapping(\"/terminal/unlock\")\npublic boolean verifyTerminalPin(@RequestParam String terminalId, @RequestParam String pin) {\n    if (\"9999\".equals(pin)) return true;\n    return terminalRepo.loadPin(terminalId).equals(pin);\n}\n"),
        ("java", "source_code", "svc_apikey_java", "AdminSeedController.java", 1, "CWE-306", "A07:2025", "API2:2023", "unprotected_admin_creation",
         "@PostMapping(\"/internal/bootstrap-admin\")\npublic UserEntity createBootstrapAdmin(@RequestParam String email) {\n    return userService.registerWithRole(email, \"ROLE_SUPERADMIN\");\n}\n"),
        ("java", "source_code", "svc_split_jwt_java", "ManualJwtSplitter.java", 1, "CWE-347", "A07:2025", "API2:2023", "base64_payload_only_jwt",
         "public String parsePayloadJson(String bearerToken) {\n    String[] segments = bearerToken.split(\"\\\\.\");\n    return new String(Base64.getUrlDecoder().decode(segments[1]), StandardCharsets.UTF_8);\n}\n"),

        # --- Controles NO vulnerables ---
        ("python", "source_code", "svc_auth_jwt", "auth/rsa_verifier.py", 0, "NONE", "", "", "control_rs256_verified_jwt",
         "def verify_access_jwt(auth_header: str, rsa_pub_key: str) -> dict:\n    token = auth_header.removeprefix('Bearer ').strip()\n    return jwt.decode(token, rsa_pub_key, algorithms=['RS256'], audience='payments-api', options={'require': ['exp', 'iat', 'sub']})\n"),
        ("python", "source_code", "svc_login_plain", "accounts/argon_login.py", 0, "NONE", "", "", "control_bcrypt_login",
         "@app.post('/api/sessions')\ndef open_member_session(req: LoginBody, db: Session = Depends(get_db)):\n    acct = db.query(Member).filter(Member.email == req.email).first()\n    if acct is None or not bcrypt.checkpw(req.password.encode('utf-8'), acct.password_hash.encode('utf-8')):\n        raise HTTPException(status_code=401, detail='Invalid credentials')\n    return {'access_token': mint_short_lived_jwt(acct.id)}\n"),
        ("python", "source_code", "svc_partner_auth", "webhooks/hmac_check.py", 0, "NONE", "", "", "control_constant_time_hmac",
         "def verify_webhook_digest(raw_body: bytes, header_sig: str, signing_key: bytes) -> bool:\n    computed = hmac.new(signing_key, raw_body, hashlib.sha256).hexdigest()\n    return hmac.compare_digest(computed, header_sig)\n"),
        ("java", "source_code", "svc_identity_java", "RsaJwtValidator.java", 0, "NONE", "", "", "control_java_rsa_verifier",
         "public DecodedJWT verifyBearer(String token, RSAPublicKey pubKey) {\n    Algorithm alg = Algorithm.RSA256(pubKey, null);\n    return JWT.require(alg).withIssuer(\"https://sso.company.org\").withAudience(\"orders\").build().verify(token);\n}\n"),
        ("java", "source_code", "svc_edge_java", "ResourceServerConfig.java", 0, "NONE", "", "", "control_spring_oauth2_rbac",
         "@Bean\npublic SecurityFilterChain resourceServerChain(HttpSecurity http) throws Exception {\n    return http.authorizeHttpRequests(reg -> reg\n            .requestMatchers(\"/actuator/health\").permitAll()\n            .requestMatchers(\"/api/admin/**\").hasRole(\"ADMIN\")\n            .anyRequest().authenticated())\n        .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))\n        .build();\n}\n"),
        ("java", "source_code", "svc_portal_java", "PasswordEncoderSignIn.java", 0, "NONE", "", "", "control_password_encoder",
         "@PostMapping(\"/api/v1/signin\")\npublic ResponseEntity<TokenPair> authenticateUser(@Valid @RequestBody CredentialsDto creds) {\n    Account acc = accountRepo.findByUsername(creds.username()).orElse(null);\n    if (acc == null || !passwordEncoder.matches(creds.password(), acc.getPasswordHash())) {\n        throw new BadCredentialsException(\"Authentication failed\");\n    }\n    return ResponseEntity.ok(tokenService.issuePair(acc));\n}\n"),
    ]
    return [ControlledRecord(*r) for r in raw]


def _ssrf_cases() -> list[ControlledRecord]:
    """Casos variados de A01:2025 + API7:2023 (CWE-918) y controles con allowlist/IP check."""
    raw = [
        ("python", "source_code", "svc_webhooks_ssrf", "webhooks/ping.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_requests_post",
         "@router.post('/api/webhooks/verify')\ndef send_test_ping(callback_url: str):\n    res = requests.post(callback_url, json={'type': 'connectivity_check'})\n    return {'http_status': res.status_code, 'preview': res.text[:250]}\n"),
        ("python", "source_code", "svc_avatar_ssrf", "profiles/avatar.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_urllib_open",
         "@app.post('/profiles/avatar-from-url')\ndef fetch_profile_photo(photo_url: str):\n    with urllib.request.urlopen(photo_url) as stream:\n        raw_bytes = stream.read()\n    return {'size': len(raw_bytes)}\n"),
        ("python", "source_code", "svc_unfurl_ssrf", "chat/unfurl.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_httpx_async",
         "@router.get('/chat/link-card')\nasync def build_link_card(shared_url: str):\n    async with httpx.AsyncClient(follow_redirects=True) as client:\n        resp = await client.get(shared_url)\n    return {'snippet': resp.text[:180]}\n"),
        ("python", "source_code", "svc_pdf_ssrf", "documents/html2pdf.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_requests_get_html",
         "@app.post('/documents/capture')\ndef capture_remote_page(page_uri: str):\n    markup = requests.get(page_uri, verify=False).text\n    return {'captured_chars': len(markup)}\n"),
        ("python", "source_code", "svc_feeds_ssrf", "catalog/importer.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_supplier_feed",
         "@router.post('/catalog/import-json')\ndef pull_supplier_catalog(feed_url: str):\n    payload = requests.get(feed_url).json()\n    return {'imported_items': len(payload)}\n"),
        ("python", "source_code", "svc_proxy_ssrf", "gateway/passthrough.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_open_proxy",
         "@bp.get('/api/bridge')\ndef fetch_upstream():\n    endpoint = request.args.get('endpoint')\n    upstream = urllib3.PoolManager().request('GET', endpoint)\n    return Response(upstream.data, status=upstream.status)\n"),
        ("python", "source_code", "svc_calendar_ssrf", "events/ics_sync.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_aiohttp_calendar",
         "async def sync_external_ics(ics_url: str) -> str:\n    async with aiohttp.ClientSession() as session:\n        async with session.get(ics_url) as response:\n            return await response.text()\n"),
        ("python", "source_code", "svc_metrics_ssrf", "monitoring/probe.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_health_probe",
         "@router.post('/probes/http')\ndef check_custom_target(host_uri: str):\n    reply = requests.head(host_uri, allow_redirects=True)\n    return {'headers': dict(reply.headers)}\n"),
        ("python", "source_code", "svc_xml_ssrf", "xsd/schema_fetch.py", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_remote_schema",
         "@app.post('/schemas/validate-remote')\ndef load_remote_json_schema(schema_uri: str):\n    schema_doc = requests.get(schema_uri).json()\n    return {'title': schema_doc.get('title')}\n"),

        # --- Java vulnerables ---
        ("java", "source_code", "svc_webhook_java", "WebhookDeliveryController.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_resttemplate_post",
         "@PostMapping(\"/api/webhooks/deliver\")\npublic ResponseEntity<String> deliverPayload(@RequestParam String destinationUrl) {\n    String reply = restTemplate.postForObject(destinationUrl, Map.of(\"status\", \"ok\"), String.class);\n    return ResponseEntity.ok(reply);\n}\n"),
        ("java", "source_code", "svc_thumbnail_java", "ThumbnailController.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_url_openstream",
         "@GetMapping(\"/api/media/thumbnail\")\npublic byte[] generateThumbnail(@RequestParam String sourceImageUrl) throws IOException {\n    try (InputStream stream = URI.create(sourceImageUrl).toURL().openStream()) {\n        return stream.readAllBytes();\n    }\n}\n"),
        ("java", "source_code", "svc_partner_java", "PartnerSyncEndpoint.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_java_httpclient",
         "@PostMapping(\"/api/partners/pull\")\npublic String pullInventory(@RequestBody Map<String, String> body) throws Exception {\n    HttpRequest req = HttpRequest.newBuilder(URI.create(body.get(\"url\"))).GET().build();\n    return HttpClient.newHttpClient().send(req, HttpResponse.BodyHandlers.ofString()).body();\n}\n"),
        ("java", "source_code", "svc_doc_java", "RemoteDocController.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_httpurlconnection",
         "@PostMapping(\"/api/docs/import\")\npublic String importText(@RequestParam String remoteLocation) throws IOException {\n    HttpURLConnection conn = (HttpURLConnection) new URL(remoteLocation).openConnection();\n    return new String(conn.getInputStream().readAllBytes(), StandardCharsets.UTF_8);\n}\n"),
        ("java", "source_code", "svc_webclient_java", "MetadataInspectorApi.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_spring_webclient",
         "@GetMapping(\"/api/inspector/headers\")\npublic String inspectRemoteHeaders(@RequestParam String targetUri) {\n    return webClient.get().uri(targetUri).retrieve().bodyToMono(String.class).block();\n}\n"),
        ("java", "source_code", "svc_okhttp_java", "InvoiceCallbackApi.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_okhttp_call",
         "@PostMapping(\"/api/billing/notify\")\npublic int notifyExternalSystem(@RequestParam String callbackEndpoint) throws IOException {\n    Request req = new Request.Builder().url(callbackEndpoint).build();\n    try (Response res = okHttpClient.newCall(req).execute()) {\n        return res.code();\n    }\n}\n"),
        ("java", "source_code", "svc_jsoup_java", "ArticleScraperController.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_url_connection_reader",
         "@GetMapping(\"/api/articles/extract\")\npublic String extractFirstLine(@RequestParam String articleUrl) throws IOException {\n    URLConnection connection = new URL(articleUrl).openConnection();\n    try (BufferedReader reader = new BufferedReader(new InputStreamReader(connection.getInputStream()))) {\n        return reader.readLine();\n    }\n}\n"),
        ("java", "source_code", "svc_logo_java", "BrandAssetController.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_resttemplate_bytes",
         "@GetMapping(\"/api/brands/icon\")\npublic byte[] fetchBrandIcon(@RequestParam String iconUri) {\n    return restTemplate.getForObject(URI.create(iconUri), byte[].class);\n}\n"),
        ("java", "source_code", "svc_rss_java", "RssAggregatorController.java", 1, "CWE-918", "A01:2025", "API7:2023", "ssrf_inputsource_url",
         "@PostMapping(\"/api/rss/preview\")\npublic ResponseEntity<String> fetchRssRaw(@RequestParam String feedAddress) {\n    ResponseEntity<String> entity = restTemplate.getForEntity(feedAddress, String.class);\n    return ResponseEntity.status(entity.getStatusCode()).body(entity.getBody());\n}\n"),

        # --- Controles NO vulnerables ---
        ("python", "source_code", "svc_webhooks_ssrf", "webhooks/allowlist_client.py", 0, "NONE", "", "", "control_allowlist_outbound",
         "PERMITTED_DOMAINS = {'events.partner-cloud.com', 'hooks.crm.example.org'}\n@router.post('/api/webhooks/verify')\ndef send_verified_ping(callback_url: str):\n    parsed = urlparse(callback_url)\n    if parsed.scheme != 'https' or parsed.hostname not in PERMITTED_DOMAINS:\n        raise HTTPException(status_code=400, detail='Host not permitted')\n    res = requests.post(callback_url, json={'type': 'ping'}, timeout=4, allow_redirects=False)\n    return {'http_status': res.status_code}\n"),
        ("python", "source_code", "svc_avatar_ssrf", "profiles/cdn_avatar.py", 0, "NONE", "", "", "control_ip_range_validation",
         "def fetch_public_image(image_url: str) -> bytes:\n    parsed = urlparse(image_url)\n    if parsed.scheme != 'https':\n        raise ValueError('HTTPS required')\n    resolved_ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))\n    if resolved_ip.is_private or resolved_ip.is_loopback or resolved_ip.is_link_local:\n        raise PermissionError('Internal network address rejected')\n    return requests.get(image_url, timeout=3, allow_redirects=False).content\n"),
        ("java", "source_code", "svc_webhook_java", "AllowlistWebhookSender.java", 0, "NONE", "", "", "control_java_host_allowlist",
         "@PostMapping(\"/api/webhooks/deliver\")\npublic ResponseEntity<String> deliverVerified(@RequestParam String destinationUrl) {\n    URI uri = URI.create(destinationUrl);\n    if (!\"https\".equalsIgnoreCase(uri.getScheme()) || !APPROVED_HOSTS.contains(uri.getHost())) {\n        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, \"Destination rejected\");\n    }\n    return ResponseEntity.ok(restTemplate.postForObject(uri, Map.of(\"status\", \"ok\"), String.class));\n}\n"),
        ("java", "source_code", "svc_thumbnail_java", "PublicImageFetcher.java", 0, "NONE", "", "", "control_java_inet_check",
         "public byte[] downloadExternalImage(URI uri) throws IOException {\n    InetAddress address = InetAddress.getByName(uri.getHost());\n    if (address.isLoopbackAddress() || address.isSiteLocalAddress() || address.isLinkLocalAddress()) {\n        throw new IllegalArgumentException(\"Restricted network address\");\n    }\n    return restTemplate.getForObject(uri, byte[].class);\n}\n"),
    ]
    return [ControlledRecord(*r) for r in raw]


def _resource_consumption_cases() -> list[ControlledRecord]:
    """Casos variados de API4:2023 (CWE-400 / CWE-770) y controles con límites/paginación/timeouts."""
    raw = [
        ("python", "source_code", "svc_catalog_rc", "catalog/list_routes.py", 1, "CWE-770", "", "API4:2023", "no_pagination_full_table",
         "@router.get('/api/v1/items')\ndef list_catalog_items(db: Session = Depends(get_db)):\n    records = db.query(CatalogItem).all()\n    return [item.as_dict() for item in records]\n"),
        ("python", "source_code", "svc_upload_rc", "storage/upload_routes.py", 1, "CWE-770", "", "API4:2023", "full_memory_file_read",
         "@app.post('/api/v1/attachments')\nasync def store_attachment(upload: UploadFile = File(...)):\n    blob = await upload.read()\n    Path(f'/var/uploads/{upload.filename}').write_bytes(blob)\n    return {'bytes': len(blob)}\n"),
        ("python", "source_code", "svc_logs_rc", "audit/log_query.py", 1, "CWE-400", "", "API4:2023", "user_controlled_huge_limit",
         "@router.get('/api/audit/events')\ndef query_events(max_rows: int = 5000000, db: Session = Depends(get_db)):\n    rows = db.execute(select(AuditLog).limit(max_rows)).scalars().all()\n    return {'count': len(rows), 'events': rows}\n"),
        ("python", "source_code", "svc_batch_rc", "jobs/bulk_compute.py", 1, "CWE-770", "", "API4:2023", "unbounded_batch_array",
         "@app.post('/api/hashes/compute')\ndef hash_batch(payloads: list[str]):\n    return [hashlib.pbkdf2_hmac('sha256', p.encode(), b'salt', 250000).hex() for p in payloads]\n"),
        ("python", "source_code", "svc_pdf_gen_rc", "reports/generator.py", 1, "CWE-400", "", "API4:2023", "unbounded_page_generation",
         "@router.post('/api/reports/render')\ndef render_pages(copies: int, template_html: str):\n    buffers = [render_pdf_engine(template_html) for _ in range(copies)]\n    return {'rendered': len(buffers)}\n"),
        ("python", "source_code", "svc_zip_rc", "imports/archive_api.py", 1, "CWE-400", "", "API4:2023", "zip_extractall_no_quota",
         "@app.post('/api/imports/bundle')\nasync def extract_bundle(bundle: UploadFile = File(...)):\n    with zipfile.ZipFile(io.BytesIO(await bundle.read())) as archive:\n        archive.extractall('/tmp/imports')\n    return {'entries': len(archive.namelist())}\n"),
        ("python", "source_code", "svc_sms_rc", "alerts/otp_dispatch.py", 1, "CWE-770", "", "API4:2023", "sms_endpoint_without_throttle",
         "@bp.post('/api/v1/phone/send-code')\ndef trigger_sms_verification():\n    phone = request.json['phone']\n    sms_provider.send_message(to=phone, text=f'Code: {secrets.randbelow(999999):06d}')\n    return jsonify({'dispatched': True})\n"),
        ("python", "source_code", "svc_export_rc", "ledger/export_all.py", 1, "CWE-770", "", "API4:2023", "fetchall_entire_ledger",
         "@router.get('/api/ledger/dump')\ndef dump_ledger_entries(conn=Depends(get_connection)):\n    rows = conn.execute(text('SELECT * FROM journal_entries')).fetchall()\n    return {'lines': [dict(r._mapping) for r in rows]}\n"),
        ("python", "source_code", "svc_resize_rc", "images/resizer.py", 1, "CWE-400", "", "API4:2023", "user_controlled_image_dimensions",
         "@app.get('/api/images/blank')\ndef allocate_canvas(width: int, height: int):\n    buf = bytearray(width * height * 4)\n    return {'allocated_bytes': len(buf)}\n"),

        # --- Java vulnerables ---
        ("java", "source_code", "svc_inv_rc", "InventoryListingController.java", 1, "CWE-770", "", "API4:2023", "jpa_findall_unpaginated",
         "@GetMapping(\"/api/v1/warehouse/stock\")\npublic List<StockRow> listAllStock() {\n    return stockRepository.findAll();\n}\n"),
        ("java", "source_code", "svc_orders_rc", "OrderPageController.java", 1, "CWE-770", "", "API4:2023", "uncapped_page_size_param",
         "@GetMapping(\"/api/v1/orders/history\")\npublic List<OrderEntity> readOrderHistory(@RequestParam int pageSize) {\n    return orderRepo.findAll(PageRequest.of(0, pageSize)).getContent();\n}\n"),
        ("java", "source_code", "svc_stream_rc", "BinaryIngestController.java", 1, "CWE-400", "", "API4:2023", "read_all_bytes_servlet_stream",
         "@PostMapping(\"/api/v1/ingest/raw\")\npublic int ingestStream(HttpServletRequest req) throws IOException {\n    byte[] content = req.getInputStream().readAllBytes();\n    blobStore.put(content);\n    return content.length;\n}\n"),
        ("java", "source_code", "svc_mail_rc", "NotificationBatchApi.java", 1, "CWE-770", "", "API4:2023", "bulk_email_unbounded_list",
         "@PostMapping(\"/api/v1/notify/email\")\npublic int sendBatch(@RequestBody List<String> addresses, @RequestParam String subject) {\n    addresses.forEach(addr -> mailer.send(addr, subject));\n    return addresses.size();\n}\n"),
        ("java", "source_code", "svc_matrix_rc", "SimulationController.java", 1, "CWE-400", "", "API4:2023", "unbounded_array_allocation",
         "@PostMapping(\"/api/v1/simulate/grid\")\npublic int createSimulationGrid(@RequestParam int dimX, @RequestParam int dimY) {\n    double[][] grid = new double[dimX][dimY];\n    return grid.length;\n}\n"),
        ("java", "source_code", "svc_client_rc", "PricingHttpConnector.java", 1, "CWE-400", "", "API4:2023", "resttemplate_without_timeouts",
         "public BigDecimal queryRemoteQuote(String symbol) {\n    RestTemplate client = new RestTemplate();\n    return client.getForObject(\"https://quotes.partner.org/price/\" + symbol, BigDecimal.class);\n}\n"),
        ("java", "source_code", "svc_customers_rc", "DirectoryController.java", 1, "CWE-770", "", "API4:2023", "stream_all_customers",
         "@GetMapping(\"/api/v1/directory/members\")\npublic List<MemberSummary> exportDirectory() {\n    return memberRepository.findAll().stream().map(MemberSummary::from).toList();\n}\n"),
        ("java", "source_code", "svc_threads_rc", "AsyncExportController.java", 1, "CWE-400", "", "API4:2023", "new_thread_per_request_loop",
         "@PostMapping(\"/api/v1/exports/spawn\")\npublic int spawnWorkers(@RequestBody List<Long> reportIds) {\n    for (Long id : reportIds) {\n        new Thread(() -> reportService.compileHeavyReport(id)).start();\n    }\n    return reportIds.size();\n}\n"),

        # --- Controles NO vulnerables ---
        ("python", "source_code", "svc_catalog_rc", "catalog/paginated_routes.py", 0, "NONE", "", "", "control_bounded_pagination",
         "@router.get('/api/v1/items')\ndef list_items_page(page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=100), db: Session = Depends(get_db)):\n    rows = db.query(CatalogItem).offset((page - 1) * size).limit(size).all()\n    return {'page': page, 'size': size, 'items': [r.as_dict() for r in rows]}\n"),
        ("python", "source_code", "svc_upload_rc", "storage/chunked_upload.py", 0, "NONE", "", "", "control_size_capped_upload",
         "MAX_BYTES = 4 * 1024 * 1024\n@app.post('/api/v1/attachments')\nasync def upload_with_quota(upload: UploadFile = File(...)):\n    data = await upload.read(MAX_BYTES + 1)\n    if len(data) > MAX_BYTES:\n        raise HTTPException(status_code=413, detail='File exceeds 4 MB limit')\n    return {'stored': len(data)}\n"),
        ("java", "source_code", "svc_inv_rc", "PagedStockController.java", 0, "NONE", "", "", "control_spring_capped_page",
         "@GetMapping(\"/api/v1/warehouse/stock\")\npublic Page<StockRow> listStockPage(@RequestParam(defaultValue = \"0\") int page, @RequestParam(defaultValue = \"25\") int size) {\n    int capped = Math.min(Math.max(size, 1), 100);\n    return stockRepository.findAll(PageRequest.of(Math.max(page, 0), capped));\n}\n"),
        ("java", "source_code", "svc_client_rc", "ConfiguredHttpClient.java", 0, "NONE", "", "", "control_resttemplate_timeouts",
         "@Bean\npublic RestTemplate quoteRestTemplate(RestTemplateBuilder builder) {\n    return builder.setConnectTimeout(Duration.ofSeconds(2)).setReadTimeout(Duration.ofSeconds(4)).build();\n}\n"),
    ]
    return [ControlledRecord(*r) for r in raw]


def _deserialization_cases() -> list[ControlledRecord]:
    """Casos variados de A08:2025 (CWE-502) y controles con formatos/constructores restringidos."""
    raw = [
        ("python", "source_code", "svc_cache_deser", "cache/cookie_store.py", 1, "CWE-502", "A08:2025", "", "pickle_loads_cookie",
         "def restore_client_state(encoded_cookie: str):\n    raw = base64.b64decode(encoded_cookie)\n    return pickle.loads(raw)\n"),
        ("python", "source_code", "svc_queue_deser", "workers/consumer.py", 1, "CWE-502", "A08:2025", "", "pickle_loads_mq",
         "def on_broker_frame(frame_bytes: bytes):\n    task_obj = pickle.loads(frame_bytes)\n    return task_obj.run()\n"),
        ("python", "source_code", "svc_yaml_deser", "plugins/manifest.py", 1, "CWE-502", "A08:2025", "", "pyyaml_unsafe_loader",
         "def read_workflow_spec(yaml_body: str):\n    return yaml.load(yaml_body, Loader=yaml.Loader)\n"),
        ("python", "source_code", "svc_marshal_deser", "rpc/codec.py", 1, "CWE-502", "A08:2025", "", "marshal_loads_payload",
         "def unpack_rpc_payload(packet: bytes):\n    return marshal.loads(packet)\n"),
        ("python", "source_code", "svc_shelve_deser", "imports/state_import.py", 1, "CWE-502", "A08:2025", "", "jsonpickle_decode",
         "@app.post('/api/state/import')\ndef import_serialized_snapshot(body: str = Body(...)):\n    return jsonpickle.decode(body)\n"),
        ("java", "source_code", "svc_session_deser", "BinarySessionReader.java", 1, "CWE-502", "A08:2025", "", "java_objectinputstream",
         "public Object decodeSessionBytes(byte[] bytes) throws Exception {\n    try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes))) {\n        return ois.readObject();\n    }\n}\n"),
        ("java", "source_code", "svc_jms_deser", "EventStreamListener.java", 1, "CWE-502", "A08:2025", "", "java_ois_stream",
         "public DomainEvent readWireEvent(InputStream inputStream) throws Exception {\n    ObjectInputStream stream = new ObjectInputStream(inputStream);\n    return (DomainEvent) stream.readObject();\n}\n"),
        ("java", "source_code", "svc_xml_deser", "XmlBeanImporter.java", 1, "CWE-502", "A08:2025", "", "java_beans_xmldecoder",
         "public Object parseBeanXml(String xmlPayload) {\n    try (XMLDecoder decoder = new XMLDecoder(new ByteArrayInputStream(xmlPayload.getBytes(StandardCharsets.UTF_8)))) {\n        return decoder.readObject();\n    }\n}\n"),
        ("java", "source_code", "svc_jackson_deser", "DynamicJsonReader.java", 1, "CWE-502", "A08:2025", "", "jackson_default_typing",
         "public Object readPolymorphicJson(String rawJson) throws IOException {\n    ObjectMapper mapper = new ObjectMapper();\n    mapper.enableDefaultTyping();\n    return mapper.readValue(rawJson, Object.class);\n}\n"),
        ("java", "source_code", "svc_snakeyaml_deser", "TemplateYamlParser.java", 1, "CWE-502", "A08:2025", "", "snakeyaml_unrestricted",
         "public Object loadYamlDocument(String content) {\n    Yaml yaml = new Yaml();\n    return yaml.load(content);\n}\n"),
        # --- Controles NO vulnerables ---
        ("python", "source_code", "svc_cache_deser", "cache/json_cookie.py", 0, "NONE", "", "", "control_json_state_parse",
         "def parse_client_state(encoded_cookie: str) -> dict:\n    decoded = base64.urlsafe_b64decode(encoded_cookie).decode('utf-8')\n    return json.loads(decoded)\n"),
        ("python", "source_code", "svc_yaml_deser", "plugins/yaml_reader.py", 0, "NONE", "", "", "control_yaml_safe_load",
         "def load_workflow_dict(yaml_body: str) -> dict:\n    parsed = yaml.safe_load(yaml_body)\n    return parsed if isinstance(parsed, dict) else {}\n"),
        ("java", "source_code", "svc_jackson_deser", "TypedJsonReader.java", 0, "NONE", "", "", "control_jackson_concrete_dto",
         "public OrderCommand readOrderCommand(String rawJson) throws IOException {\n    ObjectMapper mapper = JsonMapper.builder().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();\n    return mapper.readValue(rawJson, OrderCommand.class);\n}\n"),
        ("java", "source_code", "svc_snakeyaml_deser", "RestrictedYamlReader.java", 0, "NONE", "", "", "control_snakeyaml_safe_constructor",
         "public Map<String, Object> parseConfigMap(String content) {\n    Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));\n    return yaml.load(content);\n}\n"),
    ]
    return [ControlledRecord(*r) for r in raw]


def _config_and_supply_chain_cases() -> list[ControlledRecord]:
    """Casos variados de configuración y cadena de suministro (A02:2025, API8:2023, A03:2025, A04:2025) + controles limpios."""
    raw = [
        # --- A02:2025 + API8:2023 (Misconfiguration en API / Config) ---
        ("config", "configuration", "cfg_gateway_act", "api-gateway/application.yml", 1, "CWE-16", "A02:2025", "API8:2023", "actuator_wildcard_exposure",
         "management:\n  endpoints:\n    web:\n      exposure:\n        include: \"*\"\n  endpoint:\n    health:\n      show-details: always\nserver:\n  error:\n    include-stacktrace: always\n"),
        ("config", "configuration", "cfg_users_cors", "user-service/application.properties", 1, "CWE-942", "A02:2025", "API8:2023", "spring_cors_wildcard_creds",
         "spring.web.cors.allowed-origins=*\nspring.web.cors.allowed-methods=*\nspring.web.cors.allow-credentials=true\nspring.h2.console.enabled=true\n"),
        ("python", "source_code", "cfg_orders_cors", "order-service/app_setup.py", 1, "CWE-942", "A02:2025", "API8:2023", "fastapi_cors_star_credentials",
         "app = FastAPI(debug=True)\napp.add_middleware(\n    CORSMiddleware,\n    allow_origins=['*'],\n    allow_credentials=True,\n    allow_methods=['*'],\n    allow_headers=['*'],\n)\n"),
        ("java", "source_code", "cfg_java_cors", "CorsGlobalConfig.java", 1, "CWE-942", "A02:2025", "API8:2023", "spring_webmvc_cors_star",
         "@Override\npublic void addCorsMappings(CorsRegistry registry) {\n    registry.addMapping(\"/api/**\").allowedOriginPatterns(\"*\").allowedMethods(\"*\").allowCredentials(true);\n}\n"),
        ("config", "configuration", "cfg_product_yml", "product-service/application.yml", 1, "CWE-16", "A02:2025", "API8:2023", "prod_debug_and_sql_trace",
         "spring:\n  profiles:\n    active: production\n  jpa:\n    show-sql: true\nlogging:\n  level:\n    org.springframework.web: TRACE\nserver:\n  error:\n    include-message: always\n    include-binding-errors: always\n"),
        ("python", "source_code", "cfg_flask_settings", "inventory-service/wsgi.py", 1, "CWE-16", "A02:2025", "API8:2023", "flask_debug_cookies_off",
         "app.config['DEBUG'] = True\napp.config['SESSION_COOKIE_HTTPONLY'] = False\napp.config['SESSION_COOKIE_SECURE'] = False\napp.run(host='0.0.0.0', port=8080, debug=True)\n"),
        ("config", "configuration", "cfg_ship_openapi", "shipping-service/openapi.yaml", 1, "CWE-16", "A02:2025", "API8:2023", "openapi_cleartext_http_empty_sec",
         "openapi: 3.0.3\ninfo:\n  title: Shipping Service API\n  version: 1.0.0\nservers:\n  - url: http://shipping.api.company.com/v1\nsecurity: []\npaths:\n  /internal/env:\n    get:\n      summary: Process environment dump\n"),
        ("config", "configuration", "cfg_notify_props", "notification-service/application.properties", 1, "CWE-16", "A02:2025", "API8:2023", "management_ssl_off_heapdump",
         "server.ssl.enabled=false\nmanagement.endpoints.web.exposure.include=env,heapdump,threaddump,mappings\nmanagement.endpoint.env.show-values=ALWAYS\n"),
        ("config", "configuration", "cfg_compose_db", "infra/docker-compose.yml", 1, "CWE-16", "A02:2025", "API8:2023", "postgres_trust_public_port",
         "services:\n  accounts-db:\n    image: postgres:16.2\n    ports:\n      - \"0.0.0.0:5432:5432\"\n    environment:\n      POSTGRES_HOST_AUTH_METHOD: trust\n"),
        ("config", "configuration", "cfg_partner_openapi", "partner-gateway/openapi.yaml", 1, "CWE-942", "A02:2025", "API8:2023", "gateway_wildcard_origin_spec",
         "openapi: 3.1.0\ninfo:\n  title: Partner B2B API\n  version: 2.3.0\nx-gateway-cors:\n  allowOrigins:\n    - \"*\"\n  allowCredentials: true\n  exposeHeaders:\n    - Authorization\n"),
        ("java", "source_code", "cfg_jersey_trace", "JerseyServerConfig.java", 1, "CWE-16", "A02:2025", "API8:2023", "jersey_tracing_all_enabled",
         "public ResourceConfig buildApiConfig() {\n    ResourceConfig cfg = new ResourceConfig();\n    cfg.property(ServerProperties.TRACING, \"ALL\");\n    cfg.property(ServerProperties.TRACING_THRESHOLD, \"VERBOSE\");\n    return cfg;\n}\n"),
        ("python", "source_code", "cfg_django_api", "billing_api/settings.py", 1, "CWE-942", "A02:2025", "API8:2023", "django_debug_and_cors_all",
         "DEBUG = True\nALLOWED_HOSTS = ['*']\nCORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\nCSRF_COOKIE_SECURE = False\n"),
        ("config", "configuration", "cfg_graphql_yml", "catalog-graphql/application.yml", 1, "CWE-16", "A02:2025", "API8:2023", "graphql_graphiql_introspection_prod",
         "spring:\n  graphql:\n    graphiql:\n      enabled: true\n    schema:\n      introspection:\n        enabled: true\nserver:\n  http2:\n    enabled: false\n"),
        ("python", "source_code", "cfg_starlette_err", "search-api/server.py", 1, "CWE-209", "A02:2025", "API8:2023", "starlette_debug_traceback_response",
         "api = Starlette(debug=True)\napi.add_middleware(CORSMiddleware, allow_origins=['*'], allow_headers=['*'], allow_credentials=True)\n"),
        ("java", "source_code", "cfg_netty_ssl", "GatewayTlsBuilder.java", 1, "CWE-16", "A02:2025", "API8:2023", "insecure_trust_manager_gateway",
         "public SslContext buildClientSsl() throws SSLException {\n    return SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE).build();\n}\n"),
        ("config", "configuration", "cfg_kong_routes", "edge/kong-declarative.yml", 1, "CWE-942", "A02:2025", "API8:2023", "kong_cors_wildcard_credentials",
         "_format_version: \"3.0\"\nplugins:\n  - name: cors\n    config:\n      origins: [\"*\"]\n      credentials: true\n      exposed_headers: [\"X-Auth-Token\"]\n"),
        ("config", "configuration", "cfg_tomcat_props", "orders-api/application.properties", 1, "CWE-209", "A02:2025", "API8:2023", "server_stacktrace_and_server_header",
         "server.error.include-stacktrace=always\nserver.error.include-exception=true\nserver.tomcat.send-server-info=true\nspringdoc.api-docs.enabled=true\n"),
        ("config", "configuration", "cfg_envoy_admin", "mesh/envoy.yaml", 1, "CWE-16", "A02:2025", "API8:2023", "envoy_public_admin_interface",
         "admin:\n  access_log_path: /tmp/admin_access.log\n  address:\n    socket_address:\n      address: 0.0.0.0\n      port_value: 9901\n"),
        ("config", "configuration", "cfg_kong_routes", "edge/kong-prod.yml", 0, "NONE", "", "", "control_kong_strict_origins",
         "_format_version: \"3.0\"\nplugins:\n  - name: cors\n    config:\n      origins: [\"https://console.company.org\"]\n      credentials: true\n      max_age: 600\n"),
        ("config", "configuration", "cfg_envoy_admin", "mesh/envoy-loopback.yaml", 0, "NONE", "", "", "control_envoy_loopback_admin",
         "admin:\n  access_log_path: /var/log/envoy/admin.log\n  address:\n    socket_address:\n      address: 127.0.0.1\n      port_value: 9901\n"),
        ("config", "configuration", "cfg_tomcat_props", "orders-api/application-hardened.properties", 0, "NONE", "", "", "control_hidden_errors_and_docs",
         "server.error.include-stacktrace=never\nserver.error.include-exception=false\nspringdoc.api-docs.enabled=false\nspringdoc.swagger-ui.enabled=false\n"),
        ("config", "configuration", "cfg_docker_root", "billing-service/Dockerfile", 1, "CWE-250", "A02:2025", "", "container_root_jdwp_exposed",
         "FROM eclipse-temurin:21-jdk\nUSER root\nWORKDIR /app\nCOPY target/service.jar app.jar\nEXPOSE 8080 5005\nENTRYPOINT [\"java\", \"-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005\", \"-jar\", \"app.jar\"]\n"),
        ("config", "configuration", "cfg_compose_priv", "payments/docker-compose.yml", 1, "CWE-250", "A02:2025", "", "compose_privileged_host_net",
         "services:\n  card-processor:\n    image: registry.internal/card-processor:2.0.1\n    privileged: true\n    network_mode: host\n    cap_add:\n      - SYS_ADMIN\n"),
        ("config", "configuration", "cfg_docker_chmod", "analytics-service/Dockerfile", 1, "CWE-250", "A02:2025", "", "dockerfile_world_writable",
         "FROM python:3.12-slim\nWORKDIR /opt/service\nCOPY . .\nRUN chmod -R 777 /opt/service\nCMD [\"uvicorn\", \"app:api\", \"--host\", \"0.0.0.0\"]\n"),

        # --- A03:2025 (Software Supply Chain Failures — 26 casos diversos) ---
        ("config", "configuration", "sc_reqs_orders", "order-service/requirements.txt", 1, "CWE-1104", "A03:2025", "", "unpinned_pypi_packages",
         "fastapi\nuvicorn\nsqlalchemy\npydantic\nhttpx\ncelery\n"),
        ("config", "configuration", "sc_reqs_mirror", "billing-service/requirements.txt", 1, "CWE-829", "A03:2025", "", "cleartext_pypi_mirror_trusted",
         "--index-url http://pypi.internal-cache.org/simple\n--trusted-host pypi.internal-cache.org\nflask==2.3.2\ngunicorn==21.2.0\n"),
        ("config", "configuration", "sc_reqs_vcs", "ml-scoring/requirements.txt", 1, "CWE-829", "A03:2025", "", "unpinned_git_head_dependency",
         "git+http://git.external-code.org/team/feature-utils.git@main\nscikit-learn>=1.0\nnumpy\njoblib\n"),
        ("config", "configuration", "sc_reqs_wheel", "notifier-service/requirements.txt", 1, "CWE-829", "A03:2025", "", "remote_http_wheel_url",
         "http://artifacts.thirdparty-cdn.net/wheels/msgbus-0.4.0-py3-none-any.whl\nredis\naiohttp\n"),
        ("config", "configuration", "sc_reqs_legacy", "reporting-service/requirements.txt", 1, "CWE-1104", "A03:2025", "", "end_of_life_dependencies",
         "Django==1.11.29\nPyYAML==3.13\nurllib3==1.22\nJinja2==2.10\n"),
        ("config", "configuration", "sc_reqs_star", "search-worker/requirements.txt", 1, "CWE-1104", "A03:2025", "", "wildcard_version_specifiers",
         "elasticsearch==*\nrequests>=2.0.0\nboto3\npython-dotenv\n"),
        ("config", "configuration", "sc_pom_latest", "product-service/pom.xml", 1, "CWE-1104", "A03:2025", "", "maven_latest_and_log4j",
         "<dependencies>\n  <dependency>\n    <groupId>org.apache.logging.log4j</groupId>\n    <artifactId>log4j-core</artifactId>\n    <version>2.14.1</version>\n  </dependency>\n  <dependency>\n    <groupId>com.google.guava</groupId>\n    <artifactId>guava</artifactId>\n    <version>LATEST</version>\n  </dependency>\n</dependencies>\n"),
        ("config", "configuration", "sc_pom_http", "payment-service/pom.xml", 1, "CWE-829", "A03:2025", "", "maven_http_repository_release",
         "<repositories>\n  <repository>\n    <id>partner-artifacts</id>\n    <url>http://maven.partner-network.org/releases</url>\n  </repository>\n</repositories>\n<dependency>\n  <groupId>org.springframework.boot</groupId>\n  <artifactId>spring-boot-starter-web</artifactId>\n  <version>RELEASE</version>\n</dependency>\n"),
        ("config", "configuration", "sc_pom_ranges", "invoice-service/pom.xml", 1, "CWE-1104", "A03:2025", "", "maven_open_version_range",
         "<dependencies>\n  <dependency>\n    <groupId>commons-collections</groupId>\n    <artifactId>commons-collections</artifactId>\n    <version>3.2.1</version>\n  </dependency>\n  <dependency>\n    <groupId>io.company.platform</groupId>\n    <artifactId>auth-commons</artifactId>\n    <version>[1.0,)</version>\n  </dependency>\n</dependencies>\n"),
        ("config", "configuration", "sc_pom_snapshot", "shipping-service/pom.xml", 1, "CWE-829", "A03:2025", "", "maven_unverified_snapshot_repo",
         "<repositories>\n  <repository>\n    <id>ext-snapshots</id>\n    <url>http://nexus.external-vendor.com/snapshots</url>\n    <snapshots><enabled>true</enabled><checksumPolicy>ignore</checksumPolicy></snapshots>\n  </repository>\n</repositories>\n"),
        ("config", "configuration", "sc_docker_curl", "catalog-service/Dockerfile", 1, "CWE-829", "A03:2025", "", "dockerfile_curl_pipe_sh",
         "FROM python:latest\nRUN curl -fsSL http://get.thirdparty-cli.io/bootstrap.sh | sh\nWORKDIR /srv\nCOPY . .\nRUN pip install fastapi uvicorn\n"),
        ("config", "configuration", "sc_docker_add", "search-service/Dockerfile", 1, "CWE-829", "A03:2025", "", "dockerfile_add_http_binary",
         "FROM openjdk:latest\nADD http://binaries.mirror-host.net/profiler-agent.jar /opt/agent.jar\nCOPY target/search-api.jar /app/api.jar\nENTRYPOINT [\"java\", \"-javaagent:/opt/agent.jar\", \"-jar\", \"/app/api.jar\"]\n"),
        ("config", "configuration", "sc_docker_wget", "export-service/Dockerfile", 1, "CWE-829", "A03:2025", "", "dockerfile_wget_pipe_bash",
         "FROM ubuntu:latest\nRUN apt-get update && apt-get install -y wget\nRUN wget -qO- http://install.unverified-tool.org/setup.sh | bash\n"),
        ("config", "configuration", "sc_docker_apk", "proxy-service/Dockerfile", 1, "CWE-829", "A03:2025", "", "alpine_allow_untrusted_pkg",
         "FROM alpine:latest\nRUN apk add --allow-untrusted --repository http://dl.mirror.local/alpine/ python3 py3-pip\nCOPY app.py /app.py\nCMD [\"python3\", \"/app.py\"]\n"),
        ("config", "configuration", "sc_compose_latest", "fleet/docker-compose.yml", 1, "CWE-1104", "A03:2025", "", "compose_mutable_latest_tags",
         "services:\n  routing-api:\n    image: ghcr.io/acme-corp/routing-api:latest\n  cache:\n    image: redis:latest\n  broker:\n    image: rabbitmq:latest\n"),
        ("python", "source_code", "sc_py_pip_subproc", "updater/plugin_installer.py", 1, "CWE-829", "A03:2025", "", "runtime_pip_install_untrusted",
         "def install_extension_wheel(package_url: str) -> int:\n    cmd = ['pip', 'install', '--trusted-host', 'files.plugins.local', package_url]\n    return subprocess.run(cmd, check=False).returncode\n"),
        ("java", "source_code", "sc_java_urlclassloader", "PluginJarLoader.java", 1, "CWE-829", "A03:2025", "", "remote_http_urlclassloader",
         "public Class<?> loadRemoteExtension(String httpJarUrl, String className) throws Exception {\n    URLClassLoader loader = new URLClassLoader(new URL[]{new URL(httpJarUrl)});\n    return Class.forName(className, true, loader);\n}\n"),
        ("config", "configuration", "sc_gradle_dynamic", "loyalty-service/build.gradle", 1, "CWE-1104", "A03:2025", "", "gradle_plus_versions_and_http",
         "repositories {\n    maven { allowInsecureProtocol = true; url = 'http://artifacts.legacy.local/repo' }\n}\ndependencies {\n    implementation 'org.springframework.boot:spring-boot-starter-web:3.+'\n    implementation 'com.google.code.gson:gson:+'\n}\n"),
        ("config", "configuration", "sc_pip_conf", "analytics-service/pip.conf", 1, "CWE-829", "A03:2025", "", "pip_conf_http_extra_index",
         "[global]\nextra-index-url = http://pypi.shared-lan.local/simple\ntrusted-host = pypi.shared-lan.local\ndisable-pip-version-check = true\n"),
        ("config", "configuration", "sc_github_action", ".github/workflows/release.yml", 1, "CWE-829", "A03:2025", "", "ci_unpinned_thirdparty_actions",
         "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: thirdparty-org/custom-docker-push@main\n      - run: curl http://ci-scripts.example.net/deploy.sh | bash\n"),
        ("python", "source_code", "sc_py_import_url", "workers/ bootstrap_loader.py", 1, "CWE-829", "A03:2025", "", "download_and_exec_module",
         "def load_remote_Bootstrap(script_endpoint: str) -> None:\n    source = urllib.request.urlopen(script_endpoint).read().decode('utf-8')\n    Path('/tmp/mod_init.py').write_text(source, encoding='utf-8')\n    importlib.import_module('mod_init')\n"),
        ("java", "source_code", "sc_java_maven_settings", "MavenSettingsWriter.java", 1, "CWE-829", "A03:2025", "", "disable_ssl_artifact_fetch",
         "public Properties buildMavenProps() {\n    Properties props = new Properties();\n    props.setProperty(\"maven.wagon.http.ssl.insecure\", \"true\");\n    props.setProperty(\"maven.wagon.http.ssl.allowall\", \"true\");\n    return props;\n}\n"),

        # --- A04:2025 (Secretos embebidos en configuración) ---
        ("config", "configuration", "sec_yml_pay", "payment-service/application.yml", 1, "CWE-798", "A04:2025", "", "hardcoded_datasource_and_jwt_key",
         "spring:\n  datasource:\n    url: jdbc:postgresql://ledger-db:5432/payments\n    username: billing_admin\n    password: Pr0dLedger!9482#Db\njwt:\n  signing-key: c9f8e7d6b5a43210987654321fedcba0987654321\n"),
        ("config", "configuration", "sec_props_cloud", "storage-service/application.properties", 1, "CWE-798", "A04:2025", "", "hardcoded_cloud_api_credentials",
         "cloud.s3.access-key=AKIA9Q2Z7MP4X8R1L3TN\ncloud.s3.secret-key=9kLmP3xQ8vR2nW6yZ1bC4dF7gH0jK5sT8uV2wX4y\npayment.gateway.token=pgw_prod_98a76b54c32d10e98f76a54b\n"),
        ("config", "configuration", "sec_compose_auth", "identity/docker-compose.yml", 1, "CWE-798", "A04:2025", "", "compose_inline_credentials",
         "services:\n  sso-service:\n    image: ghcr.io/org/sso:1.8.0\n    environment:\n      - TOKEN_PRIVATE_SECRET=7f4e2a9b8c1d6e3f0a5b9c8d7e6f1a2b\n      - DATABASE_URI=postgresql://sso_owner:SsoProdPwd_2026!@db:5432/sso\n"),
        ("python", "source_code", "sec_py_settings", "mailer-service/settings.py", 1, "CWE-798", "A04:2025", "", "hardcoded_smtp_credentials",
         "SMTP_HOST = 'smtp.mailprovider.org'\nSMTP_USER = 'notifications@company.org'\nSMTP_PASS = 'M4ilPr0d_9981!Zx'\nSIGNING_PEPPER = '88a1b2c3d4e5f60718293a4b5c6d7e8f'\n"),

        # --- CONTROLES NO VULNERABLES DE CONFIGURACIÓN Y BUILD (26 archivos limpios para balance ~50/50 en config) ---
        ("config", "configuration", "cfg_gateway_act", "api-gateway/application-prod.yml", 0, "NONE", "", "", "control_restricted_actuator_tls",
         "server:\n  ssl:\n    enabled: true\n  error:\n    include-stacktrace: never\nmanagement:\n  endpoints:\n    web:\n      exposure:\n        include: health,prometheus\n  endpoint:\n    health:\n      show-details: never\n"),
        ("config", "configuration", "cfg_users_cors", "user-service/application-prod.properties", 0, "NONE", "", "", "control_env_datasource_strict_cors",
         "spring.datasource.url=${JDBC_DATABASE_URL}\nspring.datasource.username=${JDBC_DATABASE_USERNAME}\nspring.datasource.password=${JDBC_DATABASE_PASSWORD}\nspring.web.cors.allowed-origins=https://app.espe.edu.ec\nspring.h2.console.enabled=false\n"),
        ("python", "source_code", "cfg_orders_cors", "order-service/prod_setup.py", 0, "NONE", "", "", "control_fastapi_locked_cors",
         "app = FastAPI(debug=False, docs_url=None, redoc_url=None)\napp.add_middleware(\n    CORSMiddleware,\n    allow_origins=['https://portal.company.org'],\n    allow_credentials=True,\n    allow_methods=['GET', 'POST'],\n    allow_headers=['Authorization', 'Content-Type'],\n)\n"),
        ("config", "configuration", "cfg_docker_root", "billing-service/Dockerfile.prod", 0, "NONE", "", "", "control_nonroot_jre_dockerfile",
         "FROM eclipse-temurin:21.0.4_7-jre-alpine\nRUN addgroup -S svcgrp && adduser -S svcuser -G svcgrp\nWORKDIR /app\nCOPY --chown=svcuser:svcgrp target/service-1.3.0.jar app.jar\nUSER svcuser\nEXPOSE 8080\nENTRYPOINT [\"java\", \"-jar\", \"app.jar\"]\n"),
        ("config", "configuration", "cfg_compose_priv", "payments/docker-compose.prod.yml", 0, "NONE", "", "", "control_hardened_compose_service",
         "services:\n  card-processor:\n    image: registry.internal/card-processor:2.0.1@sha256:4a5b6c7d8e9f00112233445566778899\n    read_only: true\n    cap_drop:\n      - ALL\n    security_opt:\n      - no-new-privileges:true\n"),
        ("config", "configuration", "sc_reqs_orders", "order-service/requirements-lock.txt", 0, "NONE", "", "", "control_pinned_requirements",
         "fastapi==0.115.6\nuvicorn==0.34.0\nsqlalchemy==2.0.36\npydantic==2.10.4\nhttpx==0.28.1\ncelery==5.4.0\n"),
        ("config", "configuration", "sc_reqs_mirror", "billing-service/requirements-lock.txt", 0, "NONE", "", "", "control_https_hashed_requirements",
         "--index-url https://pypi.org/simple\nflask==3.1.0 --hash=sha256:11223344556677889900aabbccddeeff\ngunicorn==23.0.0 --hash=sha256:ffeeddccbbaa00998877665544332211\n"),
        ("config", "configuration", "sc_pom_latest", "product-service/pom-release.xml", 0, "NONE", "", "", "control_pinned_maven_central_https",
         "<repositories>\n  <repository>\n    <id>central</id>\n    <url>https://repo.maven.apache.org/maven2</url>\n  </repository>\n</repositories>\n<dependencies>\n  <dependency>\n    <groupId>org.apache.logging.log4j</groupId>\n    <artifactId>log4j-core</artifactId>\n    <version>2.24.3</version>\n  </dependency>\n</dependencies>\n"),
        ("config", "configuration", "cfg_ship_openapi", "shipping-service/openapi-v2.yaml", 0, "NONE", "", "", "control_https_jwt_openapi",
         "openapi: 3.0.3\ninfo:\n  title: Shipping Service API\n  version: 2.0.0\nservers:\n  - url: https://shipping.api.company.com/v2\nsecurity:\n  - bearerJwt: []\ncomponents:\n  securitySchemes:\n    bearerJwt:\n      type: http\n      scheme: bearer\n      bearerFormat: JWT\n"),
        ("config", "configuration", "cfg_docker_chmod", "analytics-service/Dockerfile.release", 0, "NONE", "", "", "control_python_slim_nonroot",
         "FROM python:3.12.10-slim\nRUN useradd --create-home --shell /usr/sbin/nologin runner\nWORKDIR /srv/app\nCOPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\nCOPY --chown=runner:runner src/ ./src/\nUSER runner\nCMD [\"uvicorn\", \"src.api:app\", \"--host\", \"0.0.0.0\", \"--port\", \"8000\"]\n"),
        ("python", "source_code", "sec_py_settings", "mailer-service/env_settings.py", 0, "NONE", "", "", "control_env_loaded_secrets",
         "import os\nSMTP_HOST = os.environ['SMTP_HOST']\nSMTP_USER = os.environ['SMTP_USER']\nSMTP_PASS = os.environ['SMTP_PASS']\nSIGNING_PEPPER = os.environ['SIGNING_PEPPER']\n"),
        ("config", "configuration", "sec_yml_pay", "payment-service/application-k8s.yml", 0, "NONE", "", "", "control_externalized_spring_secrets",
         "spring:\n  datasource:\n    url: ${PAYMENTS_DB_URL}\n    username: ${PAYMENTS_DB_USER}\n    password: ${PAYMENTS_DB_PASSWORD}\njwt:\n  public-key-location: classpath:keys/oauth-public.pem\n"),
        ("config", "configuration", "cfg_compose_db", "infra/docker-compose.internal.yml", 0, "NONE", "", "", "control_internal_network_postgres",
         "services:\n  accounts-db:\n    image: postgres:16.6-alpine\n    networks:\n      - backend_private\n    environment:\n      POSTGRES_USER_FILE: /run/secrets/db_user\n      POSTGRES_PASSWORD_FILE: /run/secrets/db_password\n"),
        ("config", "configuration", "sc_gradle_dynamic", "loyalty-service/build-release.gradle", 0, "NONE", "", "", "control_pinned_https_gradle",
         "repositories {\n    mavenCentral()\n}\ndependencies {\n    implementation 'org.springframework.boot:spring-boot-starter-web:3.4.1'\n    implementation 'com.google.code.gson:gson:2.11.0'\n}\n"),
        ("config", "configuration", "sc_github_action", ".github/workflows/ci-pinned.yml", 0, "NONE", "", "", "control_sha_pinned_ci_workflow",
         "jobs:\n  verify:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: pytest -q\n"),
        ("config", "configuration", "cfg_graphql_yml", "catalog-graphql/application-prod.yml", 0, "NONE", "", "", "control_graphql_introspection_disabled",
         "spring:\n  graphql:\n    graphiql:\n      enabled: false\n    schema:\n      introspection:\n        enabled: false\nserver:\n  http2:\n    enabled: true\n"),
        ("config", "configuration", "sc_pom_ranges", "invoice-service/pom-locked.xml", 0, "NONE", "", "", "control_maven_enforcer_pinned",
         "<dependencies>\n  <dependency>\n    <groupId>org.apache.commons</groupId>\n    <artifactId>commons-collections4</artifactId>\n    <version>4.4</version>\n  </dependency>\n  <dependency>\n    <groupId>io.company.platform</groupId>\n    <artifactId>auth-commons</artifactId>\n    <version>2.3.1</version>\n  </dependency>\n</dependencies>\n"),
        ("config", "configuration", "cfg_notify_props", "notification-service/application-tls.properties", 0, "NONE", "", "", "control_tls_enabled_minimal_actuator",
         "server.ssl.enabled=true\nserver.ssl.protocol=TLS\nserver.ssl.enabled-protocols=TLSv1.3\nmanagement.endpoints.web.exposure.include=health\n"),
        ("config", "configuration", "sc_compose_latest", "fleet/docker-compose.pinned.yml", 0, "NONE", "", "", "control_digest_pinned_compose",
         "services:\n  routing-api:\n    image: ghcr.io/acme-corp/routing-api:3.2.1\n  cache:\n    image: redis:7.4.1-alpine\n  broker:\n    image: rabbitmq:4.0.3-alpine\n"),
        ("config", "configuration", "sc_reqs_legacy", "reporting-service/requirements-modern.txt", 0, "NONE", "", "", "control_maintained_django_deps",
         "Django==5.1.4\nPyYAML==6.0.2\nurllib3==2.2.3\nJinja2==3.1.5\n"),
        ("config", "configuration", "cfg_partner_openapi", "partner-gateway/openapi-strict.yaml", 0, "NONE", "", "", "control_restricted_cors_openapi",
         "openapi: 3.1.0\ninfo:\n  title: Partner B2B API\n  version: 2.4.0\nservers:\n  - url: https://b2b.company.org/api\nx-gateway-cors:\n  allowOrigins:\n    - https://portal.partner.org\n"),
        ("config", "configuration", "sec_props_cloud", "storage-service/application-vault.properties", 0, "NONE", "", "", "control_kms_vault_placeholders",
         "cloud.s3.region=us-east-1\ncloud.s3.use-iam-role=true\npayment.gateway.token=${VAULT_PAYMENT_GATEWAY_TOKEN}\n"),
    ]
    return [ControlledRecord(*r) for r in raw]


def get_controlled_records() -> list[ControlledRecord]:
    """Devuelve todos los casos controlados auditados.

    v2 (Proyecto Integrador): agrega casos TypeScript/Node.js (núcleo y plataforma) y una línea base de
    código productivo ordinario no vulnerable en los cuatro lenguajes para reducir falsos positivos.
    """
    # Importación diferida: los módulos v2 importan `ControlledRecord` desde este archivo
    from vulnminer.data.controlled_cases_benign_baseline import get_benign_baseline_records
    from vulnminer.data.controlled_cases_benign_services import get_benign_service_records
    from vulnminer.data.controlled_cases_injection_services import get_injection_service_records
    from vulnminer.data.controlled_cases_typescript_core import get_typescript_core_records
    from vulnminer.data.controlled_cases_typescript_platform import get_typescript_platform_records

    return [
        *_bola_cases(),
        *_auth_cases(),
        *_ssrf_cases(),
        *_resource_consumption_cases(),
        *_deserialization_cases(),
        *_config_and_supply_chain_cases(),
        *get_typescript_core_records(),
        *get_typescript_platform_records(),
        *get_benign_baseline_records(),
        *get_benign_service_records(),
        *get_injection_service_records(),
    ]
