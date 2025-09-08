from ratelimit.decorators import ratelimit
from django.http import JsonResponse
from django.utils.decorators import method_decorator
from django.views import View

# Create your views here.

authenticated_limit = ratelimit(
    key="user_or_ip",
    rate="10/m",
    method="GET",
    block=True,
)
anonymous_limit = ratelimit(key="ip", rate="5/m", method="GET", block=True)


class LoginView(View):
    """
    Example view to demonstrate rate limiting.
    """

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated:
            return authenticated_limit(super().dispatch)(request, *args, **kwargs)
        else:
            return anonymous_limit(super().dispatch)(request, *args, **kwargs)

    def get(self, request, *args, **kwargs):
        return JsonResponse({"message": "This is a rate-limited login view."})

    def post(self, request, *args, **kwargs):
        return JsonResponse({"message": "This is a rate-limited login view."})
