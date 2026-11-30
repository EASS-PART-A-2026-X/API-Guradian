import connexion

app = connexion.FlaskApp(__name__, specification_dir="specs")
app.add_api("api.json", base_path="/v1")
