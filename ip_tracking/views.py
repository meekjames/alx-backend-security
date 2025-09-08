from django.http import JsonResponse
from ratelimit.decorators import ratelimit


# Anonymous users: 5 requests per minute
@ratelimit(key="ip", rate="5/m", block=True)
def anonymous_sensitive_view(request):
    return JsonResponse({"message": "Anonymous access granted"})


# Authenticated users: 10 requests per minute
@ratelimit(key="ip", rate="10/m", method="ALL", block=True)
def authenticated_sensitive_view(request):
    if request.user.is_authenticated:
        return JsonResponse({"message": f"Hello {request.user.username}, access granted"})
    return JsonResponse({"error": "Authentication required"}, status=401)
