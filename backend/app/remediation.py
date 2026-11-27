"""Rule-specific review guidance. Examples are illustrative, never applied/executed."""


def suggestion(rule):
    if rule == "code.sql-input":
        title = "Separate SQL syntax from parameter values"
        steps = [
            "Keep the SQL statement static and bind caller values through the database driver's parameter API.",
            "Use an explicit allowlist for identifiers such as column names, which cannot be ordinary value parameters.",
        ]
        example = "# SQLite example; adapt placeholders to your driver.\ncursor.execute(\n    'SELECT * FROM items WHERE id = ?',\n    (item_id,),\n)"
        assumptions = "This illustrates SQLite value binding. The table, fields and parameter style must match your actual application."
    elif rule in {"code.shell-input", "code.executable-input"}:
        title = "Choose a fixed executable and pass literal arguments"
        steps = [
            "Prefer a library API over launching a process.",
            "If a process is required, select the executable from application-owned constants, use an argument list and disable the shell.",
            "Validate options and positional arguments; shell=False does not prevent argument injection or unsafe program behavior.",
        ]
        example = "# Illustrative fixed executable, not a replacement for your command.\nsubprocess.run(\n    ['/usr/bin/approved-tool', '--', validated_value],\n    shell=False, check=True, timeout=5,\n)"
        assumptions = "Choose an installed trusted executable and verify that it supports '--'. This example is platform-specific."
    elif rule == "code.eval-input":
        title = "Replace input-driven Python evaluation"
        steps = [
            "Remove eval/exec from the request path.",
            "Map a small allowlisted operation name to application-defined behavior, or use a data parser with a validated schema.",
        ]
        example = "# JSON is data, not Python source. Validate its schema separately.\npayload = json.loads(raw_input)\nvalidated = RequestModel.model_validate(payload)"
        assumptions = "Changing serialization formats changes the API contract. JSON still needs size, nesting and schema limits."
    elif rule in {"code.deserialize-input", "code.yaml-input"}:
        title = "Parse untrusted data without constructing arbitrary objects"
        steps = [
            "Replace pickle/dill/marshal request payloads with a schema-validated data format.",
            "For YAML, use a supported safe loader and validate the resulting data structure.",
            "Set request size and parsing limits; a safe loader alone is not complete input validation.",
        ]
        example = "# YAML example; use JSON if YAML is unnecessary.\npayload = yaml.safe_load(raw_input)\nvalidated = RequestModel.model_validate(payload)"
        assumptions = "RequestModel represents your application schema and must be defined. Existing clients may need migration."
    elif rule == "code.file-path-input":
        title = "Keep user selections inside an application-owned file boundary"
        steps = [
            "Prefer mapping an opaque record ID to an application-owned filename.",
            "If paths must be accepted, resolve the trusted root and candidate, then enforce containment before access.",
            "Use OS/framework mechanisms that address symlink races and access permissions for the deployment.",
        ]
        example = "root = BASE_DIR.resolve()\ncandidate = (root / user_path).resolve()\nif not candidate.is_relative_to(root):\n    raise ValueError('Path outside allowed directory')\n# Review symlink/race and permission controls before opening."
        assumptions = "Containment checks alone do not prevent time-of-check/time-of-use races or authorize access to each file."
    elif rule == "code.outbound-url-input":
        title = "Constrain outbound destinations before sending requests"
        steps = [
            "Prefer application-owned service IDs mapped to fixed origins instead of accepting arbitrary URLs.",
            "Enforce allowed schemes, hosts, ports and resolved addresses; constrain outbound traffic at the network layer.",
            "Disable redirects or revalidate every redirect destination and set response/time limits.",
        ]
        example = "# Map a caller choice to a fixed, reviewed destination.\nurl = APPROVED_SERVICES[service_id]\nresponse = requests.get(url, allow_redirects=False, timeout=5)"
        assumptions = "APPROVED_SERVICES must be application-owned. DNS behavior, redirects and egress rules still need deployment review."
    elif rule.startswith("auth.jwt-") or rule == "auth.unverified-claims-identity":
        title = "Verify the token before trusting its claims"
        steps = [
            "Use an application-owned algorithm allowlist and a trusted signing key; do not select verification rules from unverified input.",
            "Require and validate the claims your API relies on, including expiry, issuer and audience where applicable.",
            "Reject decoding exceptions and establish an authenticated identity only after successful verification.",
        ]
        example = "# PyJWT illustration; obtain the key from trusted configuration.\nclaims = jwt.decode(\n    token, trusted_key, algorithms=['HS256'],\n    issuer=expected_issuer, audience=expected_audience,\n    options={'require': ['exp', 'sub']},\n)\n# Catch the library's validation errors and reject the request."
        assumptions = "Adapt the algorithm, key type, issuer/audience and exception handling to your token system. This snippet is not a custom-token verifier."
    elif rule in {"auth.hardcoded-jwt-key", "auth.django-hardcoded-signing-key"}:
        title = "Remove embedded signing material and rotate exposed keys"
        steps = [
            "Load signing material from trusted runtime configuration or a secret manager, with no source-literal fallback.",
            "Rotate any key that has been committed or distributed and consider existing sessions/tokens.",
            "Ensure missing configuration fails startup and secrets are absent from logs and repository history.",
        ]
        example = "# Example runtime configuration; missing values fail closed.\nJWT_SIGNING_KEY = os.environ['JWT_SIGNING_KEY']"
        assumptions = "Moving an exposed key into an environment variable does not undo exposure. Plan rotation and token invalidation."
    elif rule.startswith("auth."):
        title = "Use a supported password hashing and verification API"
        steps = [
            "Use the framework's adaptive password hasher and verifier rather than direct comparison or MD5/SHA-1.",
            "Hash on password creation/change and verify through the library's password-check API.",
            "Plan migration of existing stored passwords and keep authentication errors generic.",
        ]
        example = "# Django illustration; use your framework's equivalent API.\nuser.set_password(raw_password)\nuser.save()\nvalid = user.check_password(candidate_password)"
        assumptions = "Django APIs require a compatible user model. Other frameworks need an appropriate maintained password library and settings."
    elif rule == "access.unscoped-object-lookup":
        title = "Authorize the requested object for the authenticated actor"
        steps = [
            "Establish the actor using verified credentials, not a caller-supplied owner ID.",
            "Scope the object lookup by both record ID and the actor's permitted ownership/tenant relationship.",
            "Enforce policy before serializing or changing the record; test denied access with a second account.",
        ]
        example = "# Django illustration; adapt your ownership/tenant policy.\nitem = get_object_or_404(\n    Item, pk=item_id, owner=request.user,\n)"
        assumptions = "Public or delegated records may need a different policy. Authentication alone does not establish object access."
    elif rule == "access.client-privilege-assignment":
        title = "Keep role and privilege changes behind explicit authorization"
        steps = [
            "Exclude privileged fields from ordinary user-controlled serializers or request models.",
            "Provide a separate operation with an enforced administrative policy for approved privilege changes.",
            "Test that ordinary accounts cannot set staff, superuser, role or permission fields.",
        ]
        example = "# Ordinary profile input intentionally excludes privileged fields.\nclass ProfileUpdate(BaseModel):\n    model_config = ConfigDict(extra='forbid')\n    display_name: str"
        assumptions = "The example changes the accepted request shape. Enforce the administrative policy on every alternate write path too."
    else:
        return None
    return {
        "title": title,
        "steps": steps,
        "example": example,
        "assumptions": assumptions,
        "validation": [
            "Test the intended successful behavior.",
            "Add a negative test using the original untrusted input or an unauthorized account.",
            "Rescan and review the changed source; a disappearing finding is not proof of security.",
        ],
        "kind": "review_guidance",
    }
