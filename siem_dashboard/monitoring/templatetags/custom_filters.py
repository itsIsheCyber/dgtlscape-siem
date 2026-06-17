from django import template

register = template.Library()

@register.filter
def get_item(dictionary, key):
    return dictionary.get(key, 'N/A')


@register.filter
def get_nested_item(dictionary, keys):
    try:
        for key in keys.split('.'):
            dictionary = dictionary.get(key, {})
        return dictionary or 'N/A'
    except:
        return 'N/A'


