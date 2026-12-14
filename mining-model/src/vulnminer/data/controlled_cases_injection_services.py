"""Casos controlados v2: inyección (A05:2025) en controladores y servicios de microservicios modernos.

Objetivo: cubrir inyección SQL (CWE-89), de comandos del sistema (CWE-78), de código (CWE-94),
LDAP (CWE-90) y XPath (CWE-643) tal como aparece en endpoints cortos de FastAPI/Flask/Django,
Spring (`JdbcTemplate`, `EntityManager`, `ProcessBuilder`, `ScriptEngine`) y NestJS/Express/Fastify
(`DataSource.query`, `QueryBuilder`, knex, Sequelize, mysql2, `child_process`, `vm`).

Reglas de diseño:
  1. Cada positivo tiene, cuando aplica, un control contrastivo del mismo dominio que comparte
     `origin_unit` (misma partición por Union-Find) y reestructura la construcción de la consulta
     (parámetros enlazados, ORM, listas blancas, argumentos en arreglo), no solo un token.
  2. Nombres, literales y rutas neutros: ninguna pista léxica de la etiqueta.
  3. Los controles no contienen ninguna de las debilidades modeladas (consultas paginadas o con
     límite, roles en acciones administrativas, sin secretos ni URLs en claro).
"""

from __future__ import annotations

from vulnminer.data.controlled_cases import ControlledRecord

_PY = "python"
_JAVA = "java"
_TS = "typescript"
_SRC = "source_code"


def _python_injection_cases() -> list[ControlledRecord]:
    """Inyección en endpoints Python (FastAPI, Flask, Django) y controles parametrizados."""
    raw = [
        (_PY, _SRC, 'inj_hotel_rooms_py', 'hotel/rooms_api.py', 1, 'CWE-89', 'A05:2025', "", 'sql_fstring_sqlalchemy_text',
         ("@router.get('/hotels/{hotel_id}/rooms')\n"
          'def search_rooms(hotel_id: int, room_type: str = Query(...), db: Session = Depends(get_db)):\n'
          '    sql = text(f"SELECT id, number, nightly_rate FROM rooms WHERE hotel_id = {hotel_id} AND room_type = \'{room_type}\'")\n'
          '    rows = db.execute(sql).mappings().all()\n'
          "    return {'hotel': hotel_id, 'rooms': [dict(r) for r in rows]}\n")),
        (_PY, _SRC, 'inj_hotel_rooms_py', 'hotel/availability.py', 0, 'NONE', '', "", 'control_text_named_binds',
         ("@router.get('/hotels/{hotel_id}/rooms')\n"
          'def list_available_rooms(hotel_id: int, room_type: RoomType = Query(...), db: Session = Depends(get_db)):\n'
          '    stmt = text(\n'
          "        'SELECT id, number, nightly_rate FROM rooms '\n"
          "        'WHERE hotel_id = :hotel AND room_type = :kind ORDER BY number LIMIT 50'\n"
          '    )\n'
          "    result = db.execute(stmt, {'hotel': hotel_id, 'kind': room_type.value})\n"
          "    return {'hotel': hotel_id, 'available': [dict(r) for r in result.mappings()]}\n")),
        (_PY, _SRC, 'inj_clinic_agenda_py', 'clinic/appointments.py', 1, 'CWE-89', 'A05:2025', "", 'sql_percent_format_psycopg',
         ("@bp.get('/clinic/appointments')\n"
          '@login_required\n'
          'def appointments_by_doctor():\n'
          "    doctor = request.args.get('doctor', '')\n"
          "    day = request.args.get('day', '')\n"
          '    with pg_pool.connection() as conn, conn.cursor() as cur:\n'
          '        cur.execute("SELECT id, patient_name, slot FROM appointments WHERE doctor_code = \'%s\' AND visit_day = \'%s\'" % (doctor, day))\n'
          '        rows = cur.fetchall()\n'
          "    return jsonify([{'id': r[0], 'patient': r[1], 'slot': r[2]} for r in rows])\n")),
        (_PY, _SRC, 'inj_clinic_agenda_py', 'clinic/schedule.py', 0, 'NONE', '', "", 'control_psycopg_params_tuple',
         ("@bp.get('/clinic/appointments')\n"
          '@login_required\n'
          'def doctor_schedule():\n'
          "    doctor = request.args.get('doctor', '', type=str).strip()\n"
          "    day = date.fromisoformat(request.args['day'])\n"
          "    query = 'SELECT id, slot FROM appointments WHERE doctor_code = %s AND visit_day = %s ORDER BY slot LIMIT 40'\n"
          '    with pg_pool.connection() as conn, conn.cursor() as cur:\n'
          '        cur.execute(query, (doctor, day))\n'
          "        slots = [{'id': row[0], 'slot': row[1].isoformat()} for row in cur.fetchall()]\n"
          "    return jsonify({'doctor': doctor, 'slots': slots})\n")),
        (_PY, _SRC, 'inj_school_grades_py', 'school/grades_views.py', 1, 'CWE-89', 'A05:2025', "", 'sql_str_format_django_cursor',
         ("@api_view(['GET'])\n"
          '@permission_classes([IsAuthenticated])\n'
          'def course_grades(request, course_code: str):\n'
          "    term = request.query_params.get('term', '2024-1')\n"
          '    sql = "SELECT s.full_name, g.score FROM grades g JOIN students s ON s.id = g.student_id WHERE g.course = \'{}\' AND g.term = \'{}\'".format(course_code, term)\n'
          '    with connection.cursor() as cursor:\n'
          '        cursor.execute(sql)\n'
          '        data = cursor.fetchall()\n'
          "    return Response([{'student': n, 'score': float(s)} for n, s in data])\n")),
        (_PY, _SRC, 'inj_school_grades_py', 'school/grade_sheet.py', 0, 'NONE', '', "", 'control_django_orm_filter',
         ("@api_view(['GET'])\n"
          '@permission_classes([IsAuthenticated])\n'
          'def course_grade_sheet(request, course_code: str):\n'
          '    form = TermFilterSerializer(data=request.query_params)\n'
          '    form.is_valid(raise_exception=True)\n'
          "    grades = (Grade.objects.select_related('student')\n"
          "              .filter(course=course_code, term=form.validated_data['term'])\n"
          "              .order_by('student__full_name')[:100])\n"
          "    return Response([{'student': g.student.full_name, 'score': float(g.score)} for g in grades])\n")),
        (_PY, _SRC, 'inj_bank_movements_py', 'bank/movements.py', 1, 'CWE-89', 'A05:2025', "", 'sql_concat_asyncpg_order_by',
         ("@router.get('/accounts/{account_no}/movements')\n"
          "async def account_movements(account_no: str, sort: str = 'booked_at', principal: Teller = Depends(current_teller)):\n"
          '    query = "SELECT id, amount, booked_at FROM movements WHERE account_no = \'" + account_no + "\' ORDER BY " + sort\n'
          '    async with pool.acquire() as conn:\n'
          '        records = await conn.fetch(query)\n'
          '    return [dict(r) for r in records]\n')),
        (_PY, _SRC, 'inj_bank_movements_py', 'bank/history.py', 0, 'NONE', '', "", 'control_asyncpg_positional_allowlist',
         ("SORT_COLUMNS = {'date': 'booked_at', 'amount': 'amount'}\n"
          '\n'
          '\n'
          "@router.get('/accounts/{account_no}/movements')\n"
          "async def movement_history(account_no: str, sort: str = 'date', principal: Teller = Depends(current_teller)):\n"
          '    column = SORT_COLUMNS.get(sort)\n'
          '    if column is None:\n'
          "        raise HTTPException(status_code=422, detail='Unsupported sort key')\n"
          '    async with pool.acquire() as conn:\n'
          "        records = await conn.fetch(f'SELECT id, amount, booked_at FROM movements WHERE account_no = $1 ORDER BY {column} LIMIT 100', account_no)\n"
          "    return {'account': account_no, 'movements': [dict(r) for r in records]}\n")),
        (_PY, _SRC, 'inj_parcels_search_py', 'logistics/parcels.py', 1, 'CWE-89', 'A05:2025', "", 'sql_concat_where_clause',
         ("@router.get('/parcels/search')\n"
          'def search_parcels(city: str, carrier: str, db: Session = Depends(get_db), user=Depends(require_staff)):\n'
          '    clause = "destination_city = \'" + city + "\' AND carrier = \'" + carrier + "\'"\n'
          "    result = db.execute(text('SELECT tracking_code, status, eta FROM parcels WHERE ' + clause))\n"
          "    return [{'code': r.tracking_code, 'status': r.status, 'eta': str(r.eta)} for r in result]\n")),
        (_PY, _SRC, 'inj_parcels_search_py', 'logistics/parcel_lookup.py', 0, 'NONE', '', "", 'control_orm_select_where',
         ("@router.get('/parcels/search')\n"
          'def find_parcels(city: str, carrier: str, page: int = 1, db: Session = Depends(get_db), user=Depends(require_staff)):\n'
          '    stmt = (\n'
          '        select(Parcel.tracking_code, Parcel.status, Parcel.eta)\n'
          '        .where(Parcel.destination_city == city, Parcel.carrier == carrier)\n'
          '        .order_by(Parcel.eta)\n'
          '        .limit(50)\n'
          '        .offset((max(page, 1) - 1) * 50)\n'
          '    )\n'
          "    return [{'code': c, 'status': s, 'eta': str(e)} for c, s, e in db.execute(stmt)]\n")),
        (_PY, _SRC, 'inj_library_books_py', 'library/catalog.py', 1, 'CWE-89', 'A05:2025', "", 'sql_fstring_like_lookup',
         ("@app.route('/library/books')\n"
          'def search_catalog():\n'
          "    title = request.args.get('title', '')\n"
          "    author = request.args.get('author', '')\n"
          '    conn = catalog_db()\n'
          '    cur = conn.execute(f"SELECT isbn, title, author FROM books WHERE title LIKE \'%{title}%\' AND author LIKE \'%{author}%\' LIMIT 30")\n'
          '    books = [dict(isbn=r[0], title=r[1], author=r[2]) for r in cur.fetchall()]\n'
          '    return jsonify(books=books)\n')),
        (_PY, _SRC, 'inj_library_books_py', 'library/browse.py', 0, 'NONE', '', "", 'control_qmark_bound_params',
         ("@app.route('/library/books')\n"
          'def browse_catalog():\n'
          "    title = request.args.get('title', '')[:80]\n"
          "    author = request.args.get('author', '')[:80]\n"
          '    conn = catalog_db()\n'
          '    cur = conn.execute(\n'
          "        'SELECT isbn, title, author FROM books WHERE title LIKE ? AND author LIKE ? ORDER BY title LIMIT 30',\n"
          "        (f'%{title}%', f'%{author}%'),\n"
          '    )\n'
          "    return jsonify(books=[{'isbn': i, 'title': t, 'author': a} for i, t, a in cur.fetchall()])\n")),
        (_PY, _SRC, 'inj_gym_members_py', 'gym/members_views.py', 1, 'CWE-89', 'A05:2025', "", 'sql_fstring_django_raw',
         ('class MemberLookupView(LoginRequiredMixin, View):\n'
          '    def get(self, request, branch_id: int):\n'
          "        plan = request.GET.get('plan', 'basic')\n"
          '        members = GymMember.objects.raw(\n'
          '            f"SELECT * FROM gym_member WHERE branch_id = {branch_id} AND plan_code = \'{plan}\' ORDER BY joined_on DESC LIMIT 25"\n'
          '        )\n'
          "        payload = [{'id': m.id, 'name': m.full_name, 'plan': m.plan_code} for m in members]\n"
          "        return JsonResponse({'members': payload})\n")),
        (_PY, _SRC, 'inj_gym_members_py', 'gym/branch_members.py', 0, 'NONE', '', "", 'control_django_queryset_choices',
         ('class BranchMembersView(LoginRequiredMixin, View):\n'
          '    def get(self, request, branch_id: int):\n'
          "        plan = request.GET.get('plan', 'basic')\n"
          '        if plan not in MembershipPlan.values:\n'
          "            return JsonResponse({'error': 'Unknown plan'}, status=422)\n"
          "        members = GymMember.objects.filter(branch_id=branch_id, plan_code=plan).only('id', 'full_name').order_by('-joined_on')[:25]\n"
          "        return JsonResponse({'members': [{'id': m.id, 'name': m.full_name} for m in members]})\n")),
        (_PY, _SRC, 'inj_hr_department_py', 'hr/transfers.py', 1, 'CWE-89', 'A05:2025', "", 'sql_fstring_update_statement',
         ("@router.post('/hr/employees/{employee_id}/department')\n"
          'def move_employee(employee_id: int, body: DepartmentChange, db: Session = Depends(get_db), hr=Depends(require_hr_role)):\n'
          '    db.execute(text(f"UPDATE employees SET department = \'{body.department}\', cost_center = \'{body.cost_center}\' WHERE id = {employee_id}"))\n'
          '    db.commit()\n'
          "    return {'employee': employee_id, 'department': body.department}\n")),
        (_PY, _SRC, 'inj_hr_department_py', 'hr/reassignment.py', 0, 'NONE', '', "", 'control_orm_attribute_update',
         ("@router.post('/hr/employees/{employee_id}/department')\n"
          'def reassign_employee(employee_id: int, body: DepartmentChange, db: Session = Depends(get_db), hr=Depends(require_hr_role)):\n'
          '    employee = db.get(Employee, employee_id)\n'
          '    if employee is None:\n'
          "        raise HTTPException(status_code=404, detail='Employee not found')\n"
          '    employee.department = body.department\n'
          '    employee.cost_center = body.cost_center\n'
          '    db.commit()\n'
          "    return {'employee': employee.id, 'department': employee.department}\n")),
        (_PY, _SRC, 'inj_retail_stock_py', 'retail/inventory.py', 1, 'CWE-89', 'A05:2025', "", 'sql_fstring_psycopg_cursor',
         ("@router.get('/stores/{store_id}/stock')\n"
          'def stock_levels(store_id: int, sku_prefix: str, conn: psycopg.Connection = Depends(pg_conn)):\n'
          '    with conn.cursor(row_factory=dict_row) as cur:\n'
          '        cur.execute(f"SELECT sku, quantity, reorder_point FROM inventory WHERE store_id = {store_id} AND sku LIKE \'{sku_prefix}%\'")\n'
          '        items = cur.fetchmany(200)\n'
          "    return {'store': store_id, 'items': items}\n")),
        (_PY, _SRC, 'inj_retail_stock_py', 'retail/stock_snapshot.py', 0, 'NONE', '', "", 'control_psycopg_named_params',
         ("@router.get('/stores/{store_id}/stock')\n"
          "def stock_snapshot(store_id: int, sku_prefix: constr(pattern=r'^[A-Z0-9-]{2,12}$'), conn: psycopg.Connection = Depends(pg_conn)):\n"
          "    query = 'SELECT sku, quantity, reorder_point FROM inventory WHERE store_id = %(store)s AND sku LIKE %(prefix)s ORDER BY sku LIMIT 200'\n"
          '    with conn.cursor(row_factory=dict_row) as cur:\n'
          "        cur.execute(query, {'store': store_id, 'prefix': sku_prefix + '%'})\n"
          '        rows = cur.fetchall()\n'
          "    return {'store': store_id, 'count': len(rows), 'items': rows}\n")),
        (_PY, _SRC, 'inj_events_report_py', 'events/attendance.py', 1, 'CWE-89', 'A05:2025', "", 'sql_fstring_pandas_read_sql',
         ("@bp.get('/events/<int:event_id>/attendance-report')\n"
          "@roles_required('organizer')\n"
          'def attendance_report(event_id: int):\n'
          "    region = request.args.get('region', 'all')\n"
          '    frame = pd.read_sql(f"SELECT ticket_tier, COUNT(*) AS seats FROM tickets WHERE event_id = {event_id} AND region = \'{region}\' GROUP BY ticket_tier", engine)\n'
          "    return jsonify(frame.to_dict(orient='records'))\n")),
        (_PY, _SRC, 'inj_gallery_thumbs_py', 'media/thumbnails.py', 1, 'CWE-78', 'A05:2025', "", 'os_command_subprocess_shell',
         ("@router.post('/gallery/{album_id}/thumbnails')\n"
          'def build_thumbnail(album_id: int, body: ThumbRequest, user=Depends(current_user)):\n'
          "    source = f'/srv/gallery/{album_id}/{body.filename}'\n"
          "    result = subprocess.run(f'convert {source} -resize {body.size} /srv/thumbs/{album_id}.jpg', shell=True, capture_output=True, text=True)\n"
          '    if result.returncode != 0:\n'
          '        raise HTTPException(status_code=500, detail=result.stderr)\n'
          "    return {'album': album_id, 'thumbnail': f'/thumbs/{album_id}.jpg'}\n")),
        (_PY, _SRC, 'inj_gallery_thumbs_py', 'media/resize.py', 0, 'NONE', '', "", 'control_subprocess_arg_list_allowlist',
         ("ALLOWED_SIZES = {'small': '160x160', 'medium': '480x480'}\n"
          '\n'
          '\n'
          "@router.post('/gallery/{album_id}/thumbnails')\n"
          'def render_thumbnail(album_id: int, body: ThumbRequest, user=Depends(current_user)):\n'
          '    size = ALLOWED_SIZES.get(body.size)\n'
          '    name = Path(body.filename).name\n'
          "    if size is None or not re.fullmatch(r'[\\w-]{1,64}\\.(jpg|png)', name):\n"
          "        raise HTTPException(status_code=422, detail='Unsupported image request')\n"
          '    source = GALLERY_ROOT / str(album_id) / name\n'
          "    subprocess.run(['convert', str(source), '-resize', size, str(THUMB_ROOT / f'{album_id}.jpg')], shell=False, check=True, timeout=30)\n"
          "    return {'album': album_id, 'thumbnail': f'/thumbs/{album_id}.jpg'}\n")),
        (_PY, _SRC, 'inj_noc_trace_py', 'noc/traceroute.py', 1, 'CWE-78', 'A05:2025', "", 'os_command_os_system_concat',
         ("@bp.post('/ops/network/trace')\n"
          "@roles_required('noc')\n"
          'def trace_route():\n'
          "    target = request.json.get('target', '')\n"
          "    log_file = f'/var/log/noc/trace_{int(time.time())}.log'\n"
          "    status = os.system('traceroute -m 15 ' + target + ' > ' + log_file)\n"
          "    return jsonify({'target': target, 'exit_code': status, 'log': log_file})\n")),
        (_PY, _SRC, 'inj_noc_trace_py', 'noc/path_probe.py', 0, 'NONE', '', "", 'control_ipaddress_validated_argv',
         ("@bp.post('/ops/network/trace')\n"
          "@roles_required('noc')\n"
          'def run_traceroute():\n'
          '    try:\n'
          "        address = ipaddress.ip_address(request.json.get('target', ''))\n"
          '    except ValueError:\n'
          "        return jsonify({'error': 'Target must be an IP address'}), 422\n"
          "    completed = subprocess.run(['traceroute', '-m', '15', str(address)], capture_output=True, text=True, timeout=60)\n"
          "    return jsonify({'target': str(address), 'exit_code': completed.returncode, 'hops': completed.stdout.splitlines()[:30]})\n")),
        (_PY, _SRC, 'inj_insurance_quote_py', 'insurance/quotes.py', 1, 'CWE-94', 'A05:2025', "", 'code_eval_calculator_expression',
         ("@router.post('/insurance/quotes/calculate')\n"
          'def calculate_premium(body: FormulaIn, agent=Depends(current_agent)):\n'
          "    variables = {'age': body.age, 'coverage': body.coverage, 'risk': body.risk_score}\n"
          '    premium = eval(body.expression, {}, variables)\n'
          "    return {'quote_id': uuid4().hex, 'premium': round(float(premium), 2)}\n")),
        (_PY, _SRC, 'inj_insurance_quote_py', 'insurance/premium.py', 0, 'NONE', '', "", 'control_literal_eval_numeric_factors',
         ("@router.post('/insurance/quotes/calculate')\n"
          'def compute_premium(body: FactorsIn, agent=Depends(current_agent)):\n'
          '    factors = ast.literal_eval(body.factors)\n'
          '    if not isinstance(factors, (list, tuple)) or not all(isinstance(f, (int, float)) for f in factors):\n'
          "        raise HTTPException(status_code=422, detail='Factors must be numeric')\n"
          '    premium = body.coverage * RATE_TABLE[body.plan]\n'
          '    for factor in factors[:10]:\n'
          '        premium *= max(0.5, min(float(factor), 2.0))\n'
          "    return {'quote_id': uuid4().hex, 'premium': round(premium, 2)}\n")),
        (_PY, _SRC, 'inj_supplier_xml_py', 'suppliers/catalog_xml.py', 1, 'CWE-643', 'A05:2025', "", 'xpath_fstring_lxml',
         ("@router.get('/suppliers/catalog/items')\n"
          'def supplier_items(supplier: str, category: str, user=Depends(current_user)):\n'
          '    tree = etree.parse(CATALOG_PATH)\n'
          '    nodes = tree.xpath(f"//supplier[@code=\'{supplier}\']/item[@category=\'{category}\']")\n'
          "    return [{'sku': n.get('sku'), 'name': n.findtext('name')} for n in nodes[:100]]\n")),
    ]
    return [ControlledRecord(*r) for r in raw]


def _java_injection_cases() -> list[ControlledRecord]:
    """Inyección en controladores y servicios Spring y controles con enlaces de parámetros."""
    raw = [
        (_JAVA, _SRC, 'inj_hotel_bookings_java', 'BookingQueryController.java', 1, 'CWE-89', 'A05:2025', "", 'sql_jdbctemplate_concat',
         ('@GetMapping("/api/hotels/{hotelId}/bookings")\n'
          '@PreAuthorize("hasRole(\'FRONT_DESK\')")\n'
          'public List<BookingView> bookingsByGuest(@PathVariable long hotelId, @RequestParam String guestLastName) {\n'
          '    String sql = "SELECT id, room_no, check_in, check_out FROM bookings WHERE hotel_id = " + hotelId\n'
          '        + " AND guest_last_name = \'" + guestLastName + "\'";\n'
          '    return jdbcTemplate.query(sql, (rs, i) -> new BookingView(\n'
          '        rs.getLong("id"), rs.getString("room_no"),\n'
          '        rs.getDate("check_in").toLocalDate(), rs.getDate("check_out").toLocalDate()));\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_hotel_bookings_java', 'GuestBookingController.java', 0, 'NONE', '', "", 'control_jdbctemplate_positional_args',
         ('@GetMapping("/api/hotels/{hotelId}/bookings")\n'
          '@PreAuthorize("hasRole(\'FRONT_DESK\')")\n'
          'public List<BookingView> findGuestBookings(@PathVariable long hotelId, @RequestParam @Size(max = 60) String guestLastName) {\n'
          '    return jdbcTemplate.query(\n'
          '        "SELECT id, room_no, check_in, check_out FROM bookings WHERE hotel_id = ? AND guest_last_name = ? ORDER BY check_in DESC LIMIT 50",\n'
          '        bookingRowMapper,\n'
          '        hotelId, guestLastName);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_clinic_patients_java', 'PatientSearchController.java', 1, 'CWE-89', 'A05:2025', "", 'sql_native_query_concat',
         ('@RestController\n'
          '@RequestMapping("/api/clinic")\n'
          'public class PatientSearchController {\n'
          '    @PersistenceContext\n'
          '    private EntityManager entityManager;\n'
          '\n'
          '    @GetMapping("/patients")\n'
          '    @PreAuthorize("hasRole(\'RECEPTION\')")\n'
          '    public List<Object[]> searchPatients(@RequestParam String insurer, @RequestParam String city) {\n'
          '        Query q = entityManager.createNativeQuery(\n'
          '            "SELECT id, full_name, birth_date FROM patients WHERE insurer = \'" + insurer + "\' AND city = \'" + city + "\'");\n'
          '        return q.setMaxResults(100).getResultList();\n'
          '    }\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_clinic_patients_java', 'InsurerPatientsController.java', 0, 'NONE', '', "", 'control_native_query_set_parameter',
         ('@GetMapping("/patients")\n'
          '@PreAuthorize("hasRole(\'RECEPTION\')")\n'
          'public List<PatientRow> listPatientsByInsurer(@RequestParam String insurer, @RequestParam String city) {\n'
          '    List<Object[]> rows = entityManager\n'
          '        .createNativeQuery("SELECT id, full_name, birth_date FROM patients WHERE insurer = :insurer AND city = :city ORDER BY full_name")\n'
          '        .setParameter("insurer", insurer)\n'
          '        .setParameter("city", city)\n'
          '        .setMaxResults(100)\n'
          '        .getResultList();\n'
          '    return rows.stream().map(PatientRow::fromColumns).toList();\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_school_roster_java', 'EnrollmentQueryController.java', 1, 'CWE-89', 'A05:2025', "", 'sql_jpql_create_query_concat',
         ('@GetMapping("/api/school/enrollments")\n'
          '@PreAuthorize("hasRole(\'REGISTRAR\')")\n'
          'public List<Enrollment> enrollmentsForCourse(@RequestParam String courseCode, @RequestParam String semester) {\n'
          '    String jpql = "SELECT e FROM Enrollment e WHERE e.course.code = \'" + courseCode\n'
          '        + "\' AND e.semester = \'" + semester + "\' ORDER BY e.student.lastName";\n'
          '    TypedQuery<Enrollment> query = entityManager.createQuery(jpql, Enrollment.class);\n'
          '    return query.setMaxResults(200).getResultList();\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_school_roster_java', 'CourseRosterController.java', 0, 'NONE', '', "", 'control_spring_data_derived_query',
         ('@GetMapping("/api/school/enrollments")\n'
          '@PreAuthorize("hasRole(\'REGISTRAR\')")\n'
          'public Page<EnrollmentDto> courseRoster(@RequestParam String courseCode, @RequestParam String semester,\n'
          '                                        @PageableDefault(size = 50, sort = "student.lastName") Pageable pageable) {\n'
          '    return enrollmentRepository\n'
          '        .findByCourseCodeAndSemester(courseCode, semester, pageable)\n'
          '        .map(EnrollmentDto::from);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_bank_statement_java', 'StatementExportController.java', 1, 'CWE-89', 'A05:2025', "", 'sql_statement_execute_query_concat',
         ('@GetMapping("/api/accounts/{iban}/statement")\n'
          '@PreAuthorize("@accountAccess.canView(#iban, authentication)")\n'
          'public List<StatementLine> statement(@PathVariable String iban, @RequestParam String from) throws SQLException {\n'
          '    try (Connection conn = dataSource.getConnection(); Statement st = conn.createStatement()) {\n'
          '        ResultSet rs = st.executeQuery("SELECT posted_on, description, amount FROM ledger_entries WHERE iban = \'"\n'
          '            + iban + "\' AND posted_on >= \'" + from + "\' ORDER BY posted_on");\n'
          '        List<StatementLine> lines = new ArrayList<>();\n'
          '        while (rs.next()) {\n'
          '            lines.add(new StatementLine(rs.getDate(1).toLocalDate(), rs.getString(2), rs.getBigDecimal(3)));\n'
          '        }\n'
          '        return lines;\n'
          '    }\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_bank_statement_java', 'MonthlyStatementController.java', 0, 'NONE', '', "", 'control_prepared_statement_binds',
         ('@GetMapping("/api/accounts/{iban}/statement")\n'
          '@PreAuthorize("@accountAccess.canView(#iban, authentication)")\n'
          'public List<StatementLine> monthlyStatement(@PathVariable String iban,\n'
          '                                            @RequestParam @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate from) throws SQLException {\n'
          '    String sql = "SELECT posted_on, description, amount FROM ledger_entries WHERE iban = ? AND posted_on >= ? ORDER BY posted_on LIMIT 500";\n'
          '    try (Connection conn = dataSource.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {\n'
          '        ps.setString(1, iban);\n'
          '        ps.setDate(2, Date.valueOf(from));\n'
          '        try (ResultSet rs = ps.executeQuery()) {\n'
          '            List<StatementLine> lines = new ArrayList<>();\n'
          '            while (rs.next()) lines.add(StatementLine.of(rs));\n'
          '            return lines;\n'
          '        }\n'
          '    }\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_depot_shipments_java', 'ShipmentStatusController.java', 1, 'CWE-89', 'A05:2025', "", 'sql_string_format_query_for_list',
         ('@GetMapping("/api/logistics/shipments")\n'
          '@PreAuthorize("hasRole(\'DEPOT_STAFF\')")\n'
          'public List<Map<String, Object>> shipmentsByStatus(@RequestParam String status, @RequestParam String depot) {\n'
          '    String sql = String.format(\n'
          '        "SELECT tracking_no, consignee, eta FROM shipments WHERE status = \'%s\' AND depot_code = \'%s\' LIMIT 100",\n'
          '        status, depot);\n'
          '    return jdbcTemplate.queryForList(sql);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_depot_shipments_java', 'DepotShipmentController.java', 0, 'NONE', '', "", 'control_named_parameter_jdbc',
         ('@GetMapping("/api/logistics/shipments")\n'
          '@PreAuthorize("hasRole(\'DEPOT_STAFF\')")\n'
          'public List<ShipmentRow> depotShipments(@RequestParam ShipmentStatus status,\n'
          '                                        @RequestParam @Pattern(regexp = "[A-Z]{3}[0-9]{2}") String depot) {\n'
          '    MapSqlParameterSource params = new MapSqlParameterSource()\n'
          '        .addValue("status", status.name())\n'
          '        .addValue("depot", depot);\n'
          '    return namedJdbc.query(\n'
          '        "SELECT tracking_no, consignee, eta FROM shipments WHERE status = :status AND depot_code = :depot ORDER BY eta LIMIT 100",\n'
          '        params, shipmentMapper);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_library_search_java', 'BookSearchController.java', 1, 'CWE-89', 'A05:2025', "", 'sql_like_and_order_by_concat',
         ('@GetMapping("/api/library/search")\n'
          'public List<BookDto> searchBooks(@RequestParam String keyword, @RequestParam(defaultValue = "title") String orderBy) {\n'
          '    String sql = "SELECT isbn, title, author, copies FROM books WHERE title LIKE \'%" + keyword + "%\' ORDER BY " + orderBy + " LIMIT 40";\n'
          '    return jdbcTemplate.query(sql, new BeanPropertyRowMapper<>(BookDto.class));\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_library_search_java', 'CatalogLookupController.java', 0, 'NONE', '', "", 'control_sort_allowlist_bound_like',
         ('private static final Map<String, String> SORT_FIELDS = Map.of("title", "title", "author", "author", "year", "published_year");\n'
          '\n'
          '@GetMapping("/api/library/search")\n'
          'public List<BookDto> findBooks(@RequestParam @Size(max = 80) String keyword, @RequestParam(defaultValue = "title") String orderBy) {\n'
          '    String column = SORT_FIELDS.getOrDefault(orderBy, "title");\n'
          '    String sql = "SELECT isbn, title, author, copies FROM books WHERE title LIKE ? ORDER BY " + column + " LIMIT 40";\n'
          '    return jdbcTemplate.query(sql, new BeanPropertyRowMapper<>(BookDto.class), "%" + keyword + "%");\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_gym_classes_java', 'ClassBookingController.java', 1, 'CWE-89', 'A05:2025', "", 'sql_jdbctemplate_update_in_clause',
         ('@DeleteMapping("/api/gym/classes/{classId}/bookings")\n'
          '@PreAuthorize("hasRole(\'TRAINER\')")\n'
          'public ResponseEntity<Integer> cancelBookings(@PathVariable String classId, @RequestParam String memberIds) {\n'
          '    int removed = jdbcTemplate.update(\n'
          '        "DELETE FROM class_bookings WHERE class_id = \'" + classId + "\' AND member_id IN (" + memberIds + ")");\n'
          '    log.info("Removed {} bookings from class {}", removed, classId);\n'
          '    return ResponseEntity.ok(removed);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_hr_reviews_java', 'ReviewReportService.java', 1, 'CWE-89', 'A05:2025', "", 'sql_stringbuilder_native_query',
         ('@Service\n'
          'public class ReviewReportService {\n'
          '    private final EntityManager em;\n'
          '\n'
          '    public ReviewReportService(EntityManager em) { this.em = em; }\n'
          '\n'
          '    public List<Object[]> reviewsByManager(String managerEmail, int year) {\n'
          '        StringBuilder sb = new StringBuilder("SELECT e.full_name, r.rating FROM reviews r JOIN employees e ON e.id = r.employee_id");\n'
          '        sb.append(" WHERE r.manager_email = \'").append(managerEmail).append("\'");\n'
          '        sb.append(" AND r.review_year = ").append(year);\n'
          '        return em.createNativeQuery(sb.toString()).setMaxResults(300).getResultList();\n'
          '    }\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_ops_ping_java', 'ReachabilityController.java', 1, 'CWE-78', 'A05:2025', "", 'os_command_runtime_exec_concat',
         ('@PostMapping("/api/ops/ping")\n'
          '@PreAuthorize("hasRole(\'OPERATOR\')")\n'
          'public PingResult pingHost(@RequestBody PingRequest request) throws IOException, InterruptedException {\n'
          '    Process process = Runtime.getRuntime().exec("ping -c 3 " + request.host());\n'
          '    String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);\n'
          '    int exit = process.waitFor();\n'
          '    return new PingResult(request.host(), exit, output);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_ops_ping_java', 'HostProbeController.java', 0, 'NONE', '', "", 'control_process_builder_validated_ip',
         ('@PostMapping("/api/ops/ping")\n'
          '@PreAuthorize("hasRole(\'OPERATOR\')")\n'
          'public PingResult checkReachability(@RequestBody PingRequest request) throws IOException, InterruptedException {\n'
          '    if (!InetAddressValidator.getInstance().isValid(request.host())) {\n'
          '        throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Host must be an IP address");\n'
          '    }\n'
          '    Process process = new ProcessBuilder("ping", "-c", "3", request.host()).redirectErrorStream(true).start();\n'
          '    boolean finished = process.waitFor(15, TimeUnit.SECONDS);\n'
          '    String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);\n'
          '    return new PingResult(request.host(), finished ? process.exitValue() : -1, output);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_report_archive_java', 'ReportArchiveController.java', 1, 'CWE-78', 'A05:2025', "", 'os_command_process_builder_shell',
         ('@PostMapping("/api/reports/{reportId}/archive")\n'
          '@PreAuthorize("hasRole(\'ANALYST\')")\n'
          'public ArchiveResponse archiveReport(@PathVariable long reportId, @RequestParam String label) throws Exception {\n'
          '    String cmd = "tar -czf /data/archives/" + label + ".tar.gz /data/reports/" + reportId;\n'
          '    Process proc = new ProcessBuilder("sh", "-c", cmd).inheritIO().start();\n'
          '    int code = proc.waitFor();\n'
          '    return new ArchiveResponse(reportId, label, code == 0);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_report_archive_java', 'ReportCompressionController.java', 0, 'NONE', '', "", 'control_process_builder_arg_list',
         ('@PostMapping("/api/reports/{reportId}/archive")\n'
          '@PreAuthorize("hasRole(\'ANALYST\')")\n'
          'public ArchiveResponse compressReport(@PathVariable long reportId,\n'
          '                                      @RequestParam @Pattern(regexp = "[a-z0-9_-]{3,40}") String label) throws Exception {\n'
          '    Path target = ARCHIVE_DIR.resolve(label + ".tar.gz");\n'
          '    Path source = REPORT_DIR.resolve(Long.toString(reportId));\n'
          '    Process proc = new ProcessBuilder(List.of("tar", "-czf", target.toString(), source.toString())).start();\n'
          '    if (!proc.waitFor(120, TimeUnit.SECONDS)) {\n'
          '        proc.destroyForcibly();\n'
          '        throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "Archiving timed out");\n'
          '    }\n'
          '    return new ArchiveResponse(reportId, label, proc.exitValue() == 0);\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_retail_promo_java', 'PromotionEngineController.java', 1, 'CWE-94', 'A05:2025', "", 'code_script_engine_eval',
         ('@PostMapping("/api/retail/promotions/evaluate")\n'
          '@PreAuthorize("hasRole(\'MERCHANDISER\')")\n'
          'public PromotionResult evaluatePromotion(@RequestBody PromotionRequest req) throws ScriptException {\n'
          '    ScriptEngine engine = new ScriptEngineManager().getEngineByName("javascript");\n'
          '    engine.put("basket", req.basketTotal());\n'
          '    engine.put("items", req.itemCount());\n'
          '    Object discount = engine.eval(req.formula());\n'
          '    return new PromotionResult(req.promotionCode(), new BigDecimal(discount.toString()));\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_retail_promo_java', 'PromotionPreviewController.java', 0, 'NONE', '', "", 'control_enum_rule_strategy',
         ('@PostMapping("/api/retail/promotions/evaluate")\n'
          '@PreAuthorize("hasRole(\'MERCHANDISER\')")\n'
          'public PromotionResult previewPromotion(@Valid @RequestBody PromotionRequest req) {\n'
          '    DiscountRule rule = switch (req.ruleType()) {\n'
          '        case PERCENTAGE -> basket -> basket.multiply(req.value()).divide(BigDecimal.valueOf(100), RoundingMode.HALF_UP);\n'
          '        case FLAT -> basket -> req.value().min(basket);\n'
          '        case BUY_X_GET_Y -> basket -> req.itemCount() >= 3 ? req.unitPrice() : BigDecimal.ZERO;\n'
          '    };\n'
          '    return new PromotionResult(req.promotionCode(), rule.apply(req.basketTotal()));\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_staff_directory_java', 'StaffDirectoryController.java', 1, 'CWE-90', 'A05:2025', "", 'ldap_filter_concat',
         ('@GetMapping("/api/directory/staff")\n'
          '@PreAuthorize("isAuthenticated()")\n'
          'public List<String> findStaff(@RequestParam String uid, @RequestParam String department) {\n'
          '    String filter = "(&(objectClass=person)(uid=" + uid + ")(ou=" + department + "))";\n'
          '    return ldapTemplate.search("ou=people", filter,\n'
          '        (AttributesMapper<String>) attrs -> (String) attrs.get("cn").get());\n'
          '}\n')),
        (_JAVA, _SRC, 'inj_staff_directory_java', 'PeopleLookupController.java', 0, 'NONE', '', "", 'control_ldap_query_builder',
         ('@GetMapping("/api/directory/staff")\n'
          '@PreAuthorize("isAuthenticated()")\n'
          'public List<String> lookupStaff(@RequestParam String uid, @RequestParam String department) {\n'
          '    LdapQuery query = LdapQueryBuilder.query()\n'
          '        .base("ou=people")\n'
          '        .countLimit(25)\n'
          '        .where("objectClass").is("person")\n'
          '        .and("uid").is(uid)\n'
          '        .and("ou").is(department);\n'
          '    return ldapTemplate.search(query, (AttributesMapper<String>) attrs -> (String) attrs.get("cn").get());\n'
          '}\n')),
    ]
    return [ControlledRecord(*r) for r in raw]


def _typescript_injection_cases() -> list[ControlledRecord]:
    """Inyección en controladores NestJS/Express/Fastify y controles con parámetros enlazados."""
    raw = [
        (_TS, _SRC, 'inj_gym_sessions_ts', 'gym-api/src/sessions/sessions.controller.ts', 1, 'CWE-89', 'A05:2025', "", 'sql_datasource_query_template',
         ("@Controller('gym/sessions')\n"
          'export class SessionsController {\n'
          '  constructor(private readonly dataSource: DataSource) {}\n'
          '\n'
          '  @Get()\n'
          '  @UseGuards(JwtAuthGuard)\n'
          "  async byCoach(@Query('coach') coach: string, @Query('day') day: string): Promise<SessionRow[]> {\n"
          '    return this.dataSource.query(\n'
          "      `SELECT id, room, starts_at, capacity FROM training_sessions WHERE coach_handle = '${coach}' AND day_of_week = '${day}' LIMIT 50`,\n"
          '    );\n'
          '  }\n'
          '}\n')),
        (_TS, _SRC, 'inj_gym_sessions_ts', 'gym-api/src/sessions/coach-schedule.controller.ts', 0, 'NONE', '', "", 'control_datasource_positional_params',
         ("@Controller('gym/sessions')\n"
          'export class CoachScheduleController {\n'
          '  constructor(private readonly dataSource: DataSource) {}\n'
          '\n'
          '  @Get()\n'
          '  @UseGuards(JwtAuthGuard)\n'
          '  async coachSchedule(@Query() query: CoachScheduleDto): Promise<SessionRow[]> {\n'
          "    const sql = 'SELECT id, room, starts_at, capacity FROM training_sessions WHERE coach_handle = $1 AND day_of_week = $2 ORDER BY starts_at LIMIT 50';\n"
          '    const rows: SessionRow[] = await this.dataSource.query(sql, [query.coach, query.day]);\n'
          '    return rows.map((row) => ({ ...row, capacity: Number(row.capacity) }));\n'
          '  }\n'
          '}\n')),
        (_TS, _SRC, 'inj_hotel_reviews_ts', 'hotel-api/src/reviews/reviews.service.ts', 1, 'CWE-89', 'A05:2025', "", 'sql_repository_query_concat',
         ('export class ReviewsService {\n'
          '  constructor(private readonly reviewRepository: ReviewRepository) {}\n'
          '\n'
          '  async reviewsForHotel(hotelSlug: string, minStars: string): Promise<Review[]> {\n'
          '    return this.reviewRepository.query(\n'
          '      "SELECT r.id, r.stars, r.body FROM reviews r JOIN hotels h ON h.id = r.hotel_id WHERE h.slug = \'" +\n'
          '        hotelSlug + "\' AND r.stars >= " + minStars + \' LIMIT 40\',\n'
          '    );\n'
          '  }\n'
          '}\n')),
        (_TS, _SRC, 'inj_hotel_reviews_ts', 'hotel-api/src/reviews/hotel-reviews.service.ts', 0, 'NONE', '', "", 'control_repository_find_options',
         ('export class HotelReviewsService {\n'
          '  constructor(private readonly reviewRepository: ReviewRepository) {}\n'
          '\n'
          '  async listReviews(hotelSlug: string, minStars: number): Promise<Review[]> {\n'
          '    if (!Number.isInteger(minStars) || minStars < 1 || minStars > 5) {\n'
          "      throw new UnprocessableEntityException('minStars must be between 1 and 5');\n"
          '    }\n'
          '    return this.reviewRepository.find({\n'
          '      where: { hotel: { slug: hotelSlug }, stars: MoreThanOrEqual(minStars) },\n'
          '      relations: { hotel: true },\n'
          "      order: { createdAt: 'DESC' },\n"
          '      take: 40,\n'
          '    });\n'
          '  }\n'
          '}\n')),
        (_TS, _SRC, 'inj_event_tickets_ts', 'events-api/src/tickets/tickets.controller.ts', 1, 'CWE-89', 'A05:2025', "", 'sql_querybuilder_where_template',
         ("@Get('events/:eventId/tickets')\n"
          '@UseGuards(JwtAuthGuard, OrganizerGuard)\n'
          "async ticketsByHolder(@Param('eventId') eventId: string, @Query('holder') holder: string): Promise<Ticket[]> {\n"
          '  return this.ticketRepo\n'
          "    .createQueryBuilder('t')\n"
          "    .where(`t.eventId = '${eventId}'`)\n"
          "    .andWhere(`t.holderName = '${holder}'`)\n"
          '    .take(100)\n'
          '    .getMany();\n'
          '}\n')),
        (_TS, _SRC, 'inj_event_tickets_ts', 'events-api/src/tickets/holder-tickets.controller.ts', 0, 'NONE', '', "", 'control_querybuilder_named_binds',
         ("@Get('events/:eventId/tickets')\n"
          '@UseGuards(JwtAuthGuard, OrganizerGuard)\n'
          "async holderTickets(@Param('eventId', ParseUUIDPipe) eventId: string, @Query('holder') holder: string): Promise<TicketView[]> {\n"
          '  const normalized = holder.trim().slice(0, 80);\n'
          '  const tickets = await this.ticketRepo\n'
          "    .createQueryBuilder('t')\n"
          "    .where('t.eventId = :eventId', { eventId })\n"
          "    .andWhere('t.holderName = :holder', { holder: normalized })\n"
          "    .orderBy('t.seat', 'ASC')\n"
          '    .take(100)\n'
          '    .getMany();\n'
          '  return tickets.map(toTicketView);\n'
          '}\n')),
        (_TS, _SRC, 'inj_retail_coupons_ts', 'retail-api/src/handlers/coupons.ts', 1, 'CWE-89', 'A05:2025', "", 'sql_knex_where_raw_template',
         ('export async function couponsByCampaign(req: Request, res: Response): Promise<void> {\n'
          '  const campaign = String(req.query.campaign);\n'
          "  const coupons = await db('coupons')\n"
          "    .select('code', 'discount_pct', 'expires_at')\n"
          "    .whereRaw(`campaign_name = '${campaign}' AND redeemed = false`)\n"
          '    .limit(100);\n'
          '  res.json({ campaign, coupons });\n'
          '}\n')),
        (_TS, _SRC, 'inj_retail_coupons_ts', 'retail-api/src/handlers/active-coupons.ts', 0, 'NONE', '', "", 'control_knex_raw_bindings',
         ('export async function activeCoupons(req: Request, res: Response): Promise<void> {\n'
          "  const campaign = String(req.query.campaign ?? '').slice(0, 60);\n"
          '  const result = await db.raw(\n'
          "    'SELECT code, discount_pct, expires_at FROM coupons WHERE campaign_name = ? AND redeemed = ? ORDER BY expires_at LIMIT ?',\n"
          '    [campaign, false, 100],\n'
          '  );\n'
          '  res.json({ campaign, total: result.rows.length, coupons: result.rows });\n'
          '}\n')),
        (_TS, _SRC, 'inj_bank_cards_ts', 'cards-service/src/routes/card-lookup.ts', 1, 'CWE-89', 'A05:2025', "", 'sql_fastify_pool_template',
         ('fastify.get<{ Querystring: { last4: string; status: string } }>(\n'
          "  '/cards/lookup',\n"
          '  { preHandler: [verifyStaff] },\n'
          '  async (request, reply) => {\n'
          '    const { last4, status } = request.query;\n'
          "    const result = await pool.query(`SELECT id, holder_name, status FROM cards WHERE pan_last4 = '${last4}' AND status = '${status}' LIMIT 20`);\n"
          '    return reply.send(result.rows);\n'
          '  },\n'
          ');\n')),
        (_TS, _SRC, 'inj_bank_cards_ts', 'cards-service/src/routes/card-search.ts', 0, 'NONE', '', "", 'control_fastify_query_config_values',
         ('fastify.get<{ Querystring: CardLookupQuery }>(\n'
          "  '/cards/lookup',\n"
          '  { preHandler: [verifyStaff], schema: { querystring: cardLookupSchema } },\n'
          '  async (request, reply) => {\n'
          "    const text = 'SELECT id, holder_name, status FROM cards WHERE pan_last4 = $1 AND status = $2 ORDER BY id LIMIT 20';\n"
          '    const { rows } = await pool.query({ text, values: [request.query.last4, request.query.status] });\n'
          '    return reply.code(200).send({ count: rows.length, cards: rows });\n'
          '  },\n'
          ');\n')),
        (_TS, _SRC, 'inj_school_attendance_ts', 'school-api/src/attendance/attendance.controller.ts', 1, 'CWE-89', 'A05:2025', "", 'sql_sequelize_query_template',
         ("@Get('attendance')\n"
          "@Roles('teacher')\n"
          "async attendance(@Query('classroom') classroom: string, @Query('date') date: string): Promise<AttendanceRow[]> {\n"
          '  const [rows] = await this.sequelize.query(\n'
          "    `SELECT student_id, present, note FROM attendance WHERE classroom = '${classroom}' AND taken_on = '${date}' ORDER BY student_id LIMIT 60`,\n"
          '  );\n'
          '  return rows as AttendanceRow[];\n'
          '}\n')),
        (_TS, _SRC, 'inj_school_attendance_ts', 'school-api/src/attendance/classroom-attendance.controller.ts', 0, 'NONE', '', "", 'control_sequelize_replacements',
         ("@Get('attendance')\n"
          "@Roles('teacher')\n"
          'async classroomAttendance(@Query() query: AttendanceQueryDto): Promise<AttendanceRow[]> {\n'
          '  return this.sequelize.query<AttendanceRow>(\n'
          "    'SELECT student_id, present, note FROM attendance WHERE classroom = :classroom AND taken_on = :takenOn ORDER BY student_id LIMIT 60',\n"
          '    { replacements: { classroom: query.classroom, takenOn: query.date }, type: QueryTypes.SELECT },\n'
          '  );\n'
          '}\n')),
        (_TS, _SRC, 'inj_fleet_zones_ts', 'fleet-api/src/routes/driver-zone.ts', 1, 'CWE-89', 'A05:2025', "", 'sql_mysql2_execute_concat',
         ("router.patch('/drivers/:driverId/zone', requireFleetManager, async (req: Request, res: Response) => {\n"
          '  const zone = req.body.zone as string;\n'
          '  const [result] = await connection.execute(\n'
          '    "UPDATE drivers SET zone_code = \'" + zone + "\' WHERE id = " + req.params.driverId,\n'
          '  );\n'
          '  res.json({ driverId: req.params.driverId, updated: (result as ResultSetHeader).affectedRows });\n'
          '});\n')),
        (_TS, _SRC, 'inj_fleet_zones_ts', 'fleet-api/src/routes/zone-assignment.ts', 0, 'NONE', '', "", 'control_mysql2_placeholders_validated',
         ("router.patch('/drivers/:driverId/zone', requireFleetManager, async (req: Request, res: Response) => {\n"
          '  const driverId = Number.parseInt(req.params.driverId, 10);\n'
          "  const zone = String(req.body.zone ?? '');\n"
          '  if (!Number.isInteger(driverId) || !SERVICE_ZONES.includes(zone)) {\n'
          "    return res.status(422).json({ error: 'Unknown driver or zone' });\n"
          '  }\n'
          "  const [result] = await connection.execute('UPDATE drivers SET zone_code = ? WHERE id = ?', [zone, driverId]);\n"
          '  return res.json({ driverId, updated: (result as ResultSetHeader).affectedRows });\n'
          '});\n')),
        (_TS, _SRC, 'inj_clinic_notes_ts', 'clinic-api/src/notes/notes.controller.ts', 1, 'CWE-94', 'A05:2025', "", 'code_mongo_where_template',
         ("@Get('notes/search')\n"
          '@UseGuards(JwtAuthGuard, ClinicianGuard)\n'
          "async searchNotes(@Query('author') author: string, @Query('minLength') minLength: string): Promise<ClinicalNote[]> {\n"
          '  return this.noteModel\n'
          "    .find({ $where: `this.author === '${author}' && this.body.length > ${minLength}` })\n"
          '    .limit(50)\n'
          '    .lean();\n'
          '}\n')),
        (_TS, _SRC, 'inj_doc_preview_ts', 'docs-api/src/documents/preview.controller.ts', 1, 'CWE-78', 'A05:2025', "", 'os_command_exec_template_convert',
         ("@Post('documents/:id/preview')\n"
          '@UseGuards(JwtAuthGuard)\n'
          "async renderPreview(@Param('id') id: string, @Body() dto: PreviewDto): Promise<{ preview: string }> {\n"
          '  const output = `/var/previews/${id}.png`;\n'
          '  await execAsync(`convert /var/uploads/${dto.fileName}[0] -density ${dto.density} ${output}`);\n'
          '  return { preview: output };\n'
          '}\n')),
        (_TS, _SRC, 'inj_doc_preview_ts', 'docs-api/src/documents/thumbnail.controller.ts', 0, 'NONE', '', "", 'control_execfile_density_allowlist',
         ("const DENSITIES = new Set(['72', '150', '300']);\n"
          '\n'
          "@Post('documents/:id/preview')\n"
          '@UseGuards(JwtAuthGuard)\n'
          "async createPreview(@Param('id', ParseUUIDPipe) id: string, @Body() dto: PreviewDto): Promise<{ preview: string }> {\n"
          '  const fileName = path.basename(dto.fileName);\n'
          "  if (!DENSITIES.has(dto.density) || !fileName.endsWith('.pdf')) {\n"
          "    throw new UnprocessableEntityException('Unsupported preview options');\n"
          '  }\n'
          '  const output = path.join(PREVIEW_DIR, `${id}.png`);\n'
          "  await execFileAsync('convert', [`${path.join(UPLOAD_DIR, fileName)}[0]`, '-density', dto.density, output], { timeout: 20000 });\n"
          '  return { preview: output };\n'
          '}\n')),
        (_TS, _SRC, 'inj_kpi_formula_ts', 'bi-service/src/routes/kpi.ts', 1, 'CWE-94', 'A05:2025', "", 'code_vm_run_in_new_context',
         ("router.post('/kpi/evaluate', authenticate, (req: Request, res: Response) => {\n"
          '  const metrics = {\n'
          '    revenue: Number(req.body.revenue),\n'
          '    costs: Number(req.body.costs),\n'
          '    headcount: Number(req.body.headcount),\n'
          '  };\n'
          '  const value = vm.runInNewContext(req.body.expr, metrics, { timeout: 50 });\n'
          '  res.json({ expression: req.body.expr, value });\n'
          '});\n')),
    ]
    return [ControlledRecord(*r) for r in raw]


def get_injection_service_records() -> list[ControlledRecord]:
    """Devuelve los casos v2 de inyección en controladores/servicios (Python, Java y TypeScript)."""
    return _python_injection_cases() + _java_injection_cases() + _typescript_injection_cases()
