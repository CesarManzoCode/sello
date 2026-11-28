# The Django client of sello client django (clients/django): the PKCE views
# served by runserver, and the run_schedule command. Build context:
# clients/django.
FROM python:3.14.10-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY manage.py tests.py ./
COPY sello_client ./sello_client
ENV SELLO_HISTORY_DIR=/sello
EXPOSE 53002
CMD ["python", "manage.py", "runserver", "--noreload", "0.0.0.0:53002"]
