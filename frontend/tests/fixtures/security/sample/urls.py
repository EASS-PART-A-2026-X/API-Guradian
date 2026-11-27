from django.urls import path
from . import views

urlpatterns = [
    path("weak-token/", views.weak_token),
    path("messages/<int:pk>/", views.message),
    path("owned/<int:pk>/", views.owned),
    path("roles/", views.roles),
]
