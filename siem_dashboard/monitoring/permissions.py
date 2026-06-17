from functools import wraps
from typing import Callable
from django.http import HttpResponseForbidden
from django.shortcuts import redirect
from django.urls import reverse
from django.contrib.auth.decorators import login_required
from .models import UserProfile, UserRole


def get_user_role(user) -> str:
    if not user.is_authenticated:
        return UserRole.READONLY
    try:
        return user.profile.role
    except UserProfile.DoesNotExist:
        # Return readonly if no profile exists yet
        return UserRole.READONLY


def role_required(min_role: str) -> Callable:
    """Decorator to require minimum role hierarchy for a view.
    Hierarchy: Admin > Analyst > ReadOnly.
    """
    def decorator(view_func):
        @login_required
        @wraps(view_func)
        def _wrapped_view(request, *args, **kwargs):
            user_role = get_user_role(request.user)
            # If user has no profile yet, treat as readonly
            if user_role == UserRole.READONLY and not hasattr(request.user, 'profile'):
                # For now, allow access to settings so they can set up their role
                if view_func.__name__ == 'settings':
                    return view_func(request, *args, **kwargs)
            if UserProfile.role_rank(user_role) >= UserProfile.role_rank(min_role):
                return view_func(request, *args, **kwargs)
            # If GET, show 403; if POST, also 403
            return HttpResponseForbidden("You do not have permission to perform this action.")
        return _wrapped_view
    return decorator


def is_admin(user) -> bool:
    return UserProfile.role_rank(get_user_role(user)) >= UserProfile.role_rank(UserRole.ADMIN)


def is_analyst_or_higher(user) -> bool:
    return UserProfile.role_rank(get_user_role(user)) >= UserProfile.role_rank(UserRole.ANALYST)


