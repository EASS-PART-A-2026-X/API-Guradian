from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated


class Notes(APIView):
    def get(self, request):
        return []


class ProtectedNotes(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        return {}
