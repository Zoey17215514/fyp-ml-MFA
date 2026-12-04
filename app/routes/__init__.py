def register_blueprints(app):
    from .auth import bp as auth_bp
    from .customer import bp as customer_bp
    from .admin import bp as admin_bp, dev as dev_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(customer_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(dev_bp)
