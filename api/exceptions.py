from rest_framework.views import exception_handler
from rest_framework.response import Response


def custom_exception_handler(exc, context):
    response = exception_handler(exc, context)
    
    if response is not None:
        # Standardize error format
        custom_response_data = {
            'error': True,
            'message': response.data.get('detail', 'An error occurred'),
            'details': response.data if isinstance(response.data, dict) and 'detail' not in response.data else {}
        }
        response.data = custom_response_data
    
    return response
