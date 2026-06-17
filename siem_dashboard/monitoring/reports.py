# from django.http import HttpResponse, JsonResponse
# from django.template.loader import render_to_string
# from django.utils import timezone
# from django.db.models import Q, Count
# from django.contrib.auth.decorators import login_required
# from django.views.decorators.http import require_http_methods
# # from weasyprint import HTML, CSS
# # from weasyprint.text.fonts import FontConfiguration
# from datetime import datetime, timedelta
# import json
# import io

# from .models import ThreatAlert, UserProfile, UserRole
# from django.contrib.auth.models import User

# @login_required
# @require_http_methods(["GET", "POST"])
# def generate_alert_report(request):
#     """View to generate and download PDF alert reports"""
    
#     # Check if user has sufficient permissions (Admin or Analyst)
#     user_profile = getattr(request.user, 'profile', None)
#     if not user_profile or not user_profile.has_at_least(UserRole.ANALYST):
#         return JsonResponse({'error': 'Insufficient permissions'}, status=403)
    
#     if request.method == 'GET':
#         # Return form for report parameters
#         context = {
#             'top_level_users': User.objects.filter(
#                 profile__role__in=[UserRole.ADMIN, UserRole.ANALYST]
#             ).select_related('profile')
#         }
#         return render_to_string('monitoring/report_form.html', context)
    
#     elif request.method == 'POST':
#         try:
#             # Parse request parameters
#             data = json.loads(request.body) if request.content_type == 'application/json' else request.POST
            
#             start_date_str = data.get('start_date')
#             end_date_str = data.get('end_date')
#             include_all_users = data.get('include_all_users', False)
            
#             if not start_date_str or not end_date_str:
#                 return JsonResponse({'error': 'Start date and end date are required'}, status=400)
            
#             # Parse dates
#             start_date = datetime.fromisoformat(start_date_str.replace('Z', '+00:00'))
#             end_date = datetime.fromisoformat(end_date_str.replace('Z', '+00:00'))
            
#             # Ensure end_date includes the full day
#             if end_date.time() == datetime.min.time():
#                 end_date = end_date.replace(hour=23, minute=59, second=59)
            
#             # # Generate report
#             # generator = AlertReportGenerator()
#             # pdf_content = generator.generate_pdf_report(start_date, end_date, include_all_users)
            
#             # # Create response
#             # response = HttpResponse(pdf_content, content_type='application/pdf')
#             # filename = f"siem_alert_report_{start_date.strftime('%Y%m%d')}_{end_date.strftime('%Y%m%d')}.pdf"
#             # response['Content-Disposition'] = f'attachment; filename="{filename}"'
            
#             # return response
            
#         except Exception as e:
#             return JsonResponse({'error': str(e)}, status=500)


# # @login_required
# # def alert_report_stats(request):
# #     """API endpoint to get alert statistics for a date range"""
    
# #     user_profile = getattr(request.user, 'profile', None)
# #     if not user_profile or not user_profile.has_at_least(UserRole.ANALYST):
# #         return JsonResponse({'error': 'Insufficient permissions'}, status=403)
    
# #     try:
# #         start_date_str = request.GET.get('start_date')
# #         end_date_str = request.GET.get('end_date')
# #         include_all_users = request.GET.get('include_all_users', 'false').lower() == 'true'
        
# #         if not start_date_str or not end_date_str:
# #             return JsonResponse({'error': 'Start date and end date are required'}, status=400)
        
# #         start_date = datetime.fromisoformat(start_date_str.replace('Z', '+00:00'))
# #         end_date = datetime.fromisoformat(end_date_str.replace('Z', '+00:00'))
        
#         # generator = AlertReportGenerator()
        
#     #     # Get user IDs if not including all users
#     #     if include_all_users:
#     #         user_ids = None
#     #     else:
#     #         top_users = generator.get_top_level_users()
#     #         user_ids = list(top_users.values_list('id', flat=True))
        
#     #     alerts = generator.get_alerts_for_period(start_date, end_date, user_ids)
#     #     stats = generator.generate_alert_statistics(alerts)
        
#     #     return JsonResponse(stats)
        
#     # except Exception as e:
#     #     return JsonResponse({'error': str(e)}, status=500)
