from rest_framework.decorators import api_view
from .validators import weak_decode


@api_view(["POST"])
def weak_token(request):
    return weak_decode(request.data["token"])


@api_view(["GET"])
def message(request, pk):
    record = Message.objects.get(pk=pk)
    return serialize(record)


@api_view(["GET"])
def owned(request, pk):
    return Message.objects.get(pk=pk, owner=request.user)


@api_view(["POST"])
def roles(request):
    target.is_staff = request.data["is_staff"]
    return {}
