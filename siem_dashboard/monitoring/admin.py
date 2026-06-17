from django.contrib import admin
from .models import ThreatAlert, ThreatRule, ThreatIntelligence

admin.site.register(ThreatAlert)
admin.site.register(ThreatRule)
admin.site.register(ThreatIntelligence)
# Register your models here.
