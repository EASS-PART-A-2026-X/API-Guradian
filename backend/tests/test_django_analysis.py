import io
import zipfile

from app.source_analysis import analyze_zip


def inspect(views, urls, settings="", extra=None):
    files = {
        "repo/project/settings.py": "ROOT_URLCONF = 'project.urls'\n" + settings,
        "repo/project/urls.py": "from django.urls import path, include, re_path\nfrom app import views\n"
        + urls,
        "repo/app/views.py": views,
        **(extra or {}),
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, source in files.items():
            archive.writestr(name, source)
    return analyze_zip(output.getvalue(), "django.zip")


def test_nested_includes_resolve_functions_methods_and_source_evidence():
    report = inspect(
        "from rest_framework.decorators import api_view, permission_classes\nfrom rest_framework.permissions import IsAuthenticated\n@api_view(['GET', 'POST'])\n@permission_classes([IsAuthenticated])\ndef users(request): return []\n",
        "urlpatterns = [path('api/', include('app.urls'))]\n",
        extra={
            "repo/app/urls.py": "from django.urls import path\nfrom .views import users\nurlpatterns=[path('users/<int:pk>/', users)]\n"
        },
    )
    assert {(e.path, e.method) for e in report.endpoints} == {
        ("/api/users/<int:pk>/", "GET"),
        ("/api/users/<int:pk>/", "POST"),
    }
    for endpoint in report.endpoints:
        assert endpoint.status == "auth_signals"
        assert endpoint.file == "repo/app/views.py" and endpoint.line == 5
        assert any(
            e.file == "repo/app/urls.py" and e.kind == "route"
            for e in endpoint.evidence
        )
        assert any(
            e.file == "repo/project/urls.py" and e.kind == "scope"
            for e in endpoint.evidence
        )
    assert "Django REST Framework" in report.frameworks


def test_configured_jwt_authentication_is_not_a_login_requirement():
    report = inspect(
        "from rest_framework.views import APIView\nclass Users(APIView):\n def get(self, request): return []\n def post(self, request): return {}\n",
        "urlpatterns=[path('users/', views.Users.as_view())]\n",
        "REST_FRAMEWORK={'DEFAULT_AUTHENTICATION_CLASSES':['rest_framework_simplejwt.authentication.JWTAuthentication']}\n",
    )
    assert len(report.endpoints) == 2
    assert all(e.status == "no_auth_detected" for e in report.endpoints)
    assert any(
        "do not by themselves require login" in e.message
        for e in report.endpoints[0].evidence
    )
    assert not any(e.authentication_signal for e in report.endpoints[0].evidence)


def test_default_permissions_can_be_overridden_by_empty_allowany_and_as_view():
    report = inspect(
        "from rest_framework.views import APIView\nfrom rest_framework.permissions import AllowAny\nclass Private(APIView):\n def get(self, request): return []\nclass Public(Private):\n permission_classes=[]\nclass ExplicitPublic(Private):\n permission_classes=[AllowAny]\n",
        "urlpatterns=[path('private/', views.Private.as_view()),path('public/', views.Public.as_view()),path('allow/', views.ExplicitPublic.as_view()),path('override/', views.Private.as_view(permission_classes=[]))]\n",
        "REST_FRAMEWORK={'DEFAULT_PERMISSION_CLASSES':['rest_framework.permissions.IsAuthenticated']}\n",
    )
    routes = {e.path: e for e in report.endpoints}
    assert routes["/private/"].status == "auth_signals"
    assert all(
        routes[p].status == "no_auth_detected"
        for p in ["/public/", "/allow/", "/override/"]
    )


def test_readonly_policy_is_evaluated_per_http_method():
    report = inspect(
        "from rest_framework.views import APIView\nfrom rest_framework.permissions import IsAuthenticatedOrReadOnly\nclass Items(APIView):\n permission_classes=[IsAuthenticatedOrReadOnly]\n def get(self, request): return []\n def post(self, request): return {}\n",
        "urlpatterns=[path('items/', views.Items.as_view())]\n",
    )
    routes = {e.method: e for e in report.endpoints}
    assert routes["GET"].status == "no_auth_detected"
    assert routes["POST"].status == "auth_signals"


def test_custom_permissions_and_dynamic_permission_overrides_require_review():
    report = inspect(
        "from rest_framework.views import APIView\nfrom rest_framework.permissions import IsAuthenticated\nclass Private(APIView):\n permission_classes=[IsAuthenticated]\n def get(self, request): return []\nclass Dynamic(Private):\n def get_permissions(self): return runtime_policy()\nclass Custom(Private):\n permission_classes=[MyCustomPolicy]\n",
        "urlpatterns=[path('private/', views.Private.as_view()),path('dynamic/', views.Dynamic.as_view()),path('custom/', views.Custom.as_view())]\n",
    )
    routes = {e.path: e for e in report.endpoints}
    assert routes["/private/"].status == "auth_signals"
    assert routes["/dynamic/"].status == routes["/custom/"].status == "manual_review"
    assert any(
        "get_permissions" in e.message and e.line == 7
        for e in routes["/dynamic/"].evidence
    )
    assert not any(e.authentication_signal for e in routes["/dynamic/"].evidence)


def test_permission_composition_does_not_turn_allowany_into_authentication():
    report = inspect(
        "from rest_framework.views import APIView\nfrom rest_framework.permissions import IsAuthenticated, AllowAny\nclass Public(APIView):\n permission_classes=[IsAuthenticated | AllowAny]\n def get(self, request): return []\nclass Private(Public):\n permission_classes=[IsAuthenticated & AllowAny]\n",
        "urlpatterns=[path('public/', views.Public.as_view()),path('private/', views.Private.as_view())]\n",
    )
    routes = {e.path: e for e in report.endpoints}
    assert routes["/public/"].status == "no_auth_detected"
    assert routes["/private/"].status == "auth_signals"


def test_drf_function_decorator_order_and_class_policy_decorators():
    report = inspect(
        "from rest_framework.decorators import api_view, permission_classes\nfrom rest_framework.permissions import IsAuthenticated\nfrom rest_framework.views import APIView\n@api_view(['GET'])\n@permission_classes([IsAuthenticated])\ndef correct(request): return []\n@permission_classes([IsAuthenticated])\n@api_view(['GET'])\ndef wrong(request): return []\n@permission_classes([IsAuthenticated])\nclass Protected(APIView):\n def get(self, request): return []\n",
        "urlpatterns=[path('correct/',views.correct),path('wrong/',views.wrong),path('class/',views.Protected.as_view())]\n",
    )
    routes = {e.path: e for e in report.endpoints}
    assert routes["/correct/"].status == routes["/class/"].status == "auth_signals"
    assert routes["/wrong/"].status == "manual_review"
    assert any("above @api_view" in e.message for e in routes["/wrong/"].evidence)


def test_plain_django_login_decorator_and_method_restrictions():
    report = inspect(
        "from django.contrib.auth.decorators import login_required\nfrom django.views.decorators.http import require_POST\n@login_required\n@require_POST\ndef private(request): return 'ok'\ndef public(request): return 'ok'\n",
        "urlpatterns=[path('private/',views.private),path('public/',views.public)]\n",
    )
    routes = {e.path: e for e in report.endpoints}
    assert (
        routes["/private/"].method == "POST"
        and routes["/private/"].status == "auth_signals"
    )
    assert (
        routes["/public/"].method == "ANY"
        and routes["/public/"].status == "no_auth_detected"
    )


def test_standard_drf_router_and_viewset_action_mapping():
    report = inspect(
        "from rest_framework.viewsets import ModelViewSet, ViewSet\nfrom rest_framework.permissions import IsAuthenticated\nclass Users(ModelViewSet):\n permission_classes=[IsAuthenticated]\nclass Custom(ViewSet):\n def list(self,request): return []\n",
        "from rest_framework.routers import DefaultRouter\nrouter=DefaultRouter()\nrouter.register('users',views.Users,basename='users')\nurlpatterns=[path('api/',include(router.urls)),path('custom/',views.Custom.as_view({'get':'list'}))]\n",
    )
    users = [e for e in report.endpoints if e.path.startswith("/api/users")]
    assert len(users) == 6
    assert all(e.status == "auth_signals" for e in users)
    assert {e.path for e in users} == {"/api/users/", "/api/users/<pk>/"}
    custom = next(e for e in report.endpoints if e.path == "/custom/")
    assert custom.method == "GET" and custom.function == "Custom.list"
    assert any("Custom @action" in notice for notice in report.notices)


def test_regex_dynamic_external_and_cyclic_routes_have_coverage_notices():
    report = inspect(
        "def view(request): return 'ok'\n",
        "from vendor import MissingView\nurlpatterns=[re_path(r'^items/(?P<pk>[0-9]+)/$',views.view),path(runtime_path,views.view),path('external/',MissingView.as_view()),path('loop/',include('project.urls'))]\n",
    )
    assert any(e.path_kind == "regex" for e in report.endpoints)
    external = next(e for e in report.endpoints if e.path == "/external/")
    assert external.method == "UNKNOWN" and external.status == "manual_review"
    assert any("Dynamic route path" in n for n in report.notices)
    assert any("Cyclic" in n for n in report.notices)


def test_django_framework_is_reported_even_when_only_dynamic_routes_exist():
    report = inspect("def view(request): pass\n", "urlpatterns=make_routes()\n")
    assert report.endpoints == []
    assert "Django" in report.frameworks
    assert any("Unsupported URL pattern" in n for n in report.notices)


def test_urlpattern_augmented_list_is_followed_and_dynamic_methods_are_reviewed():
    report = inspect(
        "from rest_framework.viewsets import ViewSet\nclass Users(ViewSet):\n def list(self, request): return []\n",
        "urlpatterns=[]\nurlpatterns += [path('users/',views.Users.as_view(runtime_mapping))]\n",
    )
    assert len(report.endpoints) == 1
    assert report.endpoints[0].method == "UNKNOWN"
    assert report.endpoints[0].status == "manual_review"


def test_router_respects_class_method_restrictions():
    report = inspect(
        "from rest_framework.viewsets import ModelViewSet\nclass Users(ModelViewSet):\n http_method_names=['get']\n",
        "from rest_framework.routers import SimpleRouter\nrouter=SimpleRouter(trailing_slash=False)\nrouter.register('users',views.Users,basename='users')\nurlpatterns=router.urls\n",
    )
    assert {(e.method, e.path) for e in report.endpoints} == {
        ("GET", "/users"),
        ("GET", "/users/<pk>"),
    }


def test_local_permission_with_recognized_import_name_is_not_trusted():
    report = inspect(
        "from rest_framework.views import APIView\nfrom rest_framework.permissions import IsAuthenticated\nclass IsAuthenticated: pass\nclass Users(APIView):\n permission_classes=[IsAuthenticated]\n def get(self, request): return []\n",
        "urlpatterns=[path('users/',views.Users.as_view())]\n",
    )
    assert report.endpoints[0].status == "manual_review"
