from django.urls import path, include
urlpatterns = [
    path("accounts/<int:pk>/", views.AccountDetail.as_view()),
    path("api/", include("api.urls")),
]
