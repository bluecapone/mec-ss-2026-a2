FROM python:3.12-alpine3.18

RUN apk update && apk add --no-cache postgresql-dev gcc python3-dev musl-dev

COPY app/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY app /app
WORKDIR /app
RUN mkdir -p logs

EXPOSE 5000

CMD ["python", "app.py"]
