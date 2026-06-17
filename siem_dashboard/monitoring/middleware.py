from django.http import HttpResponseForbidden
from .models import BlockedIP
from django.utils import timezone

class IPBlockingMiddleware:
    """Middleware to block requests from blocked IPs"""
    
    def __init__(self, get_response):
        self.get_response = get_response
    
    def __call__(self, request):
        # Get client IP
        client_ip = self.get_client_ip(request)
        
        # Check if IP is blocked
        try:
            blocked_ip = BlockedIP.objects.get(ip_address=client_ip)
            if blocked_ip.is_active():
                return HttpResponseForbidden("Access denied: IP address is blocked")
        except BlockedIP.DoesNotExist:
            pass
        
        response = self.get_response(request)
        return response
    
    def get_client_ip(self, request):
        """Get the client's IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip 