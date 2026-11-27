from django.urls import path
from .views import Notes, ProtectedNotes

urlpatterns = [
    path("notes/", Notes.as_view()),
    path("private-notes/", ProtectedNotes.as_view()),
]
