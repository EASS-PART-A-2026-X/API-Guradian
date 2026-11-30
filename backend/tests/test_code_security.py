import io
import zipfile

from app.source_analysis import analyze_zip


def scan(function, extra=None):
    files = {
        "repo/main.py": "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/items/{item_id}')\n"
        + function,
        **(extra or {}),
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return analyze_zip(output.getvalue(), "code.zip")


def rules(report):
    return {finding.rule for finding in report.code_findings}


def test_disabled_jwt_verification_and_expiration_have_exact_code_evidence():
    report = scan(
        "def endpoint(token: str):\n import jwt\n options={'verify_signature': False, 'verify_exp': False}\n return jwt.decode(token, key=runtime_key, algorithms=['HS256'], options=options)\n"
    )
    assert {
        "auth.jwt-verify_signature-disabled",
        "auth.jwt-verify_exp-disabled",
    } <= rules(report)
    finding = next(
        f
        for f in report.code_findings
        if f.rule == "auth.jwt-verify_signature-disabled"
    )
    assert finding.level == 2 and finding.confidence == "high"
    assert any(e.file == "repo/main.py" and e.line == 7 for e in finding.evidence)
    assert finding.id in report.endpoints[0].finding_ids


def test_mutated_local_options_and_input_selected_algorithms_are_inspected():
    report = scan(
        "def endpoint(token: str):\n import jwt\n options={'verify_signature': True}\n options['verify_signature']=False\n header=jwt.get_unverified_header(token)\n return jwt.decode(token, runtime_key, algorithms=[header['alg']], options=options)\n"
    )
    assert "auth.jwt-verify_signature-disabled" in rules(report)
    assert "auth.jwt-input-algorithm" in rules(report)


def test_verified_jwt_identity_lookup_and_debug_header_are_not_flagged_unverified():
    report = scan(
        "def endpoint(token: str):\n import jwt\n header=jwt.get_unverified_header(token)\n claims=jwt.decode(token, runtime_key, algorithms=['HS256'])\n return User.objects.get(pk=claims['sub'])\n"
    )
    assert "auth.unverified-claims-identity" not in rules(report)
    assert "access.unscoped-object-lookup" not in rules(report)
    assert all(
        check.outcome != "no_findings" for check in report.endpoints[0].code_checks
    )


def test_unverified_claims_in_identity_lookup_are_reported_without_secret_values():
    report = scan(
        "def endpoint(token: str):\n from jose import jwt\n claims=jwt.get_unverified_claims(token)\n return User.objects.get(pk=claims['sub'])\n"
    )
    assert "auth.unverified-claims-identity" in rules(report)
    secret = "never-include-this-key-in-metadata"
    report = scan(
        f"def endpoint(token: str):\n import jwt\n return jwt.decode(token, {secret!r}, algorithms=['HS256'])\n"
    )
    assert "auth.hardcoded-jwt-key" in rules(report)
    assert secret not in report.model_dump_json()


def test_jwt_exception_fallback_is_distinguished_from_rejection():
    failed = scan(
        "def endpoint(token: str):\n import jwt\n try:\n  return jwt.decode(token,runtime_key,algorithms=['HS256'])\n except jwt.InvalidTokenError:\n  return True\n"
    )
    assert "auth.jwt-exception-success" in rules(failed)
    closed = scan(
        "def endpoint(token: str):\n import jwt\n from fastapi import HTTPException\n try:\n  return jwt.decode(token,runtime_key,algorithms=['HS256'])\n except jwt.InvalidTokenError:\n  raise HTTPException(401)\n"
    )
    assert "auth.jwt-exception-success" not in rules(closed)


def test_password_hashing_rule_does_not_flag_file_checksums_or_framework_hashing():
    weak = scan(
        "def endpoint(request):\n import hashlib\n password=request.data['password']\n return hashlib.md5(password.encode()).hexdigest()\n"
    )
    assert "auth.fast-password-hash" in rules(weak)
    checksum = scan(
        "def endpoint(data: bytes):\n import hashlib\n return hashlib.md5(data).hexdigest()\n"
    )
    assert "auth.fast-password-hash" not in rules(checksum)
    safe = scan(
        "def endpoint(request):\n from django.contrib.auth.hashers import make_password\n user.password=make_password(request.data['password'])\n return {}\n"
    )
    assert "auth.raw-password-assignment" not in rules(safe)


def test_plain_password_comparisons_queries_and_assignments():
    report = scan(
        "def endpoint(request):\n password=request.data['password']\n user.password=password\n other=User.objects.get(password=password)\n return user.password==password\n"
    )
    assert {
        "auth.raw-password-comparison",
        "auth.raw-password-query",
        "auth.raw-password-assignment",
    } <= rules(report)


def test_request_id_is_followed_into_local_helper_and_exact_file():
    report = scan(
        "def endpoint(item_id: int):\n from helpers import load\n return load(item_id)\n",
        {
            "repo/helpers.py": "def load(identifier):\n return Message.objects.get(pk=identifier)\n"
        },
    )
    finding = next(
        f for f in report.code_findings if f.rule == "access.unscoped-object-lookup"
    )
    assert finding.level == 3
    assert any(e.file == "repo/helpers.py" and e.line == 2 for e in finding.evidence)
    assert any(e.file == "repo/main.py" and e.kind == "call" for e in finding.evidence)


def test_actor_scoped_queryset_is_distinguished_from_caller_supplied_owner():
    safe = scan(
        "def endpoint(request,item_id:int):\n return Message.objects.filter(owner=request.user).get(pk=item_id)\n"
    )
    assert "access.unscoped-object-lookup" not in rules(safe)
    unsafe = scan(
        "def endpoint(request,item_id:int):\n return Message.objects.get(pk=item_id,owner_id=request.data['owner_id'])\n"
    )
    assert "access.unscoped-object-lookup" in rules(unsafe)
    excluded = scan(
        "def endpoint(request,item_id:int):\n return Message.objects.exclude(owner=request.user).get(pk=item_id)\n"
    )
    assert "access.unscoped-object-lookup" in rules(excluded)


def test_matching_dominating_owner_denial_protects_use_but_logging_does_not():
    prefix = "def endpoint(request,item_id:int):\n from fastapi import HTTPException\n item=Message.objects.get(pk=item_id)\n"
    protected = scan(
        prefix
        + " if item.owner_id != request.user.id:\n  raise HTTPException(403)\n return serialize(item)\n"
    )
    assert "access.unscoped-object-lookup" not in rules(protected)
    logging = scan(
        prefix
        + " if item.owner_id != request.user.id:\n  log('denied')\n return serialize(item)\n"
    )
    assert "access.unscoped-object-lookup" in rules(logging)
    late = scan(
        prefix
        + " output=serialize(item)\n if item.owner_id != request.user.id:\n  raise HTTPException(403)\n return output\n"
    )
    assert "access.unscoped-object-lookup" in rules(late)


def test_conditional_or_wrong_object_guard_does_not_hide_unprotected_use():
    report = scan(
        "def endpoint(request,item_id:int,flag:bool):\n from fastapi import HTTPException\n item=Message.objects.get(pk=item_id)\n if flag:\n  if item.owner_id != request.user.id:\n   raise HTTPException(403)\n return serialize(item)\n"
    )
    assert "access.unscoped-object-lookup" in rules(report)
    wrong = scan(
        "def endpoint(request,item_id:int):\n from fastapi import HTTPException\n item=Message.objects.get(pk=item_id)\n other=Message.objects.filter(owner=request.user).first()\n if other.owner_id != request.user.id:\n  raise HTTPException(403)\n return serialize(item)\n"
    )
    assert "access.unscoped-object-lookup" in rules(wrong)


def test_object_permission_hook_is_review_evidence_and_does_not_validate_late_checks():
    protected = scan(
        "def endpoint(request,item_id:int):\n item=Message.objects.get(pk=item_id)\n self.check_object_permissions(request,item)\n return serialize(item)\n"
    )
    assert "access.unscoped-object-lookup" not in rules(protected)
    late = scan(
        "def endpoint(request,item_id:int):\n item=Message.objects.get(pk=item_id)\n output=serialize(item)\n self.check_object_permissions(request,item)\n return output\n"
    )
    assert "access.unscoped-object-lookup" in rules(late)


def test_untrusted_privilege_assignment_and_dominating_staff_guard():
    report = scan(
        "def endpoint(request):\n user.is_staff=request.data['is_staff']\n return {}\n"
    )
    assert "access.client-privilege-assignment" in rules(report)
    protected = scan(
        "def endpoint(request):\n from fastapi import HTTPException\n if not request.user.is_staff:\n  raise HTTPException(403)\n user.is_staff=request.data['is_staff']\n return {}\n"
    )
    assert "access.client-privilege-assignment" not in rules(protected)


def test_effective_drf_staff_policy_is_distinguished_from_authenticated_only():
    from test_django_analysis import inspect

    source = "from rest_framework.views import APIView\nfrom rest_framework.permissions import IsAdminUser, IsAuthenticated\nclass Roles(APIView):\n permission_classes=[IsAdminUser]\n def post(self,request):\n  target.is_staff=request.data['is_staff']\n  return {}\nclass Weak(Roles):\n permission_classes=[IsAuthenticated]\n"
    report = inspect(
        source,
        "urlpatterns=[path('admin/',views.Roles.as_view()),path('weak/',views.Weak.as_view())]\n",
    )
    by_path = {e.path: e for e in report.endpoints}
    finding = next(
        f
        for f in report.code_findings
        if f.rule == "access.client-privilege-assignment"
    )
    assert finding.id not in by_path["/admin/"].finding_ids
    assert finding.id in by_path["/weak/"].finding_ids


def test_arithmetic_and_mixed_owner_values_do_not_count_as_actor_scope():
    arithmetic = scan(
        "def endpoint(request,item_id:int):\n return Message.objects.get(pk=item_id,owner_id=request.user.id+1)\n"
    )
    assert "access.unscoped-object-lookup" in rules(arithmetic)
    mixed = scan(
        "def endpoint(request,item_id:int):\n return Message.objects.filter(pk=item_id,owner_id__in=[request.user.id,123]).first()\n"
    )
    assert "access.unscoped-object-lookup" in rules(mixed)


def test_lazy_queryset_can_be_scoped_before_use_or_checked_after_materialization():
    scoped = scan(
        "def endpoint(request,item_id:int):\n return Message.objects.filter(pk=item_id).filter(owner=request.user).first()\n"
    )
    assert "access.unscoped-object-lookup" not in rules(scoped)
    checked = scan(
        "def endpoint(request,item_id:int):\n from fastapi import HTTPException\n item=Message.objects.filter(pk=item_id).first()\n if item.owner_id != request.user.id:\n  raise HTTPException(403)\n return serialize(item)\n"
    )
    assert "access.unscoped-object-lookup" not in rules(checked)


def test_conditional_permission_hook_is_not_a_dominating_access_check():
    report = scan(
        "def endpoint(request,item_id:int,flag:bool):\n item=Message.objects.get(pk=item_id)\n if flag:\n  self.check_object_permissions(request,item)\n return serialize(item)\n"
    )
    assert "access.unscoped-object-lookup" in rules(report)


def test_flask_json_password_and_applied_nested_guard_wrapper():
    report = scan(
        "def endpoint(request):\n import hashlib\n data=request.get_json()\n return hashlib.sha1(data['password'].encode()).hexdigest()\n"
    )
    assert "auth.fast-password-hash" in rules(report)
    source = "from flask import Flask\nimport jwt\napp=Flask(__name__)\ndef token_required(f):\n def wrapped(*args,**kwargs):\n  return jwt.decode(token,runtime_key,options={'verify_signature':False})\n return wrapped\n@app.get('/secret')\n@token_required\ndef secret(): return {}\n"
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("app.py", source)
    result = analyze_zip(output.getvalue(), "wrapper.zip")
    assert "auth.jwt-verify_signature-disabled" in rules(result)


def test_pydantic_password_field_and_typed_sqlmodel_session_are_supported():
    password = scan(
        "def endpoint(payload: LoginBody):\n import hashlib\n return hashlib.sha1(payload.password.encode()).hexdigest()\n"
    )
    assert "auth.fast-password-hash" in rules(password)
    session = scan(
        "def endpoint(item_id:int,db:Session):\n return db.get(Message,item_id)\n",
        {"repo/session.py": ""},
    )
    # An unqualified, unresolved Session is not guessed to be SQLAlchemy.
    assert "access.unscoped-object-lookup" not in rules(session)


def test_sqlalchemy_session_annotation_and_query_predicates():
    source = "from fastapi import FastAPI\nfrom sqlmodel import Session\napp=FastAPI()\n@app.get('/messages/{pk}')\ndef endpoint(pk:int,db:Session):\n return db.get(Message,pk)\n"
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("app.py", source)
    assert "access.unscoped-object-lookup" in rules(
        analyze_zip(output.getvalue(), "session.zip")
    )
    filtered = scan(
        "def endpoint(request,item_id:int):\n return Message.query.filter(Message.id==item_id,Message.owner_id==request.user.id).first()\n"
    )
    assert "access.unscoped-object-lookup" not in rules(filtered)


def test_django_preferred_weak_hasher_and_staff_decorator():
    from test_django_analysis import inspect

    report = inspect(
        "from django.contrib.admin.views.decorators import staff_member_required\n@staff_member_required\ndef roles(request):\n target.is_staff=request.POST['is_staff']\n return {}\n",
        "urlpatterns=[path('roles/',views.roles)]\n",
        "PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher']\n",
    )
    assert "auth.weak-django-password-hasher" in rules(report)
    assert "access.client-privilege-assignment" not in rules(report)


def test_password_kdf_output_is_not_reported_as_raw_assignment():
    report = scan(
        "def endpoint(request):\n import hashlib\n user.password=hashlib.pbkdf2_hmac('sha256',request.data['password'].encode(),salt,600000)\n return {}\n"
    )
    assert "auth.raw-password-assignment" not in rules(report)
    malformed = scan(
        "def endpoint(request):\n x={}\n x.get([])\n return request.data.get([])\n"
    )
    assert malformed.code_analysis_version == 4
