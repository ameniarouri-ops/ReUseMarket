require "sinatra/base"
require "sqlite3"
require "securerandom"
require "openssl"
require "rack/utils"

class ReUseMarket < Sinatra::Base
  CATEGORIES = %w[Furniture Books Electronics Clothes Kitchen Other].freeze
  LIMITS = { "title" => 80, "description" => 1000, "city" => 60, "message" => 600 }.freeze
  PASSWORD_ITERATIONS = 120_000
  PASSWORD_LENGTH = 32

  DB = SQLite3::Database.new(ENV.fetch("DB_PATH", File.join(__dir__, "reuse.db")))
  DB.results_as_hash = true
  DB.execute_batch <<~SQL
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      category TEXT NOT NULL,
      city TEXT NOT NULL,
      given INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
      requester_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      message TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','declined')),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(item_id, requester_id)
    );
    CREATE INDEX IF NOT EXISTS idx_items_browse ON items(given, category, id);
    CREATE INDEX IF NOT EXISTS idx_requests_owner ON requests(item_id, status);
  SQL

  # Keep legacy starter-database rows hidden: they have no account owner.
  item_columns = DB.execute("PRAGMA table_info(items)").map { |column| column["name"] }
  unless item_columns.include?("owner_id")
    DB.execute("ALTER TABLE items ADD COLUMN owner_id INTEGER REFERENCES users(id)")
    DB.execute("UPDATE items SET given = 1 WHERE owner_id IS NULL")
  end

  set :session_secret, ENV.fetch("SESSION_SECRET") { SecureRandom.hex(64) }
  set :sessions, httponly: true, same_site: :lax, secure: ENV["RACK_ENV"] == "production"
  set :erb, escape_html: true
  use Rack::Protection::AuthenticityToken unless ENV["RACK_ENV"] == "test"

  helpers do
    def csrf_field
      token = Rack::Protection::AuthenticityToken.token(session)
      %(<input type="hidden" name="authenticity_token" value="#{Rack::Utils.escape_html(token)}">)
    end

    def current_user
      @current_user ||= DB.get_first_row("SELECT id, email FROM users WHERE id = ?", [session[:user_id]]) if session[:user_id]
    end

    def signed_in?
      !current_user.nil?
    end

    def require_login!
      redirect "/login" unless signed_in?
    end

    def item!(id)
      DB.get_first_row("SELECT * FROM items WHERE id = ?", [id]) || halt(404, "Not found")
    end

    def safe_return_path(path)
      valid = path.to_s.start_with?("/") && !path.to_s.start_with?("//") &&
               !path.to_s.include?("\\") && !path.to_s.match?(/[\r\n]/)
      valid ? path : "/"
    end

    def password_digest(password, salt)
      OpenSSL::PKCS5.pbkdf2_hmac(password, salt, PASSWORD_ITERATIONS, PASSWORD_LENGTH, "sha256").unpack1("H*")
    end

    def password_valid?(password, salt, expected)
      Rack::Utils.secure_compare(password_digest(password, salt), expected)
    end
  end

  before { @current_user = nil }

  get "/" do
    sql = "SELECT id, title, category, city, description FROM items WHERE given = 0"
    args = []
    q = params["q"].to_s.strip[0, 80]
    unless q.empty?
      sql << " AND (title LIKE ? OR city LIKE ? OR description LIKE ?)"
      args.concat(["%#{q}%"] * 3)
    end
    if CATEGORIES.include?(params["category"])
      sql << " AND category = ?"
      args << params["category"]
    end
    @items = DB.execute("#{sql} ORDER BY id DESC", args)
    erb :index
  end

  get "/register" do
    redirect "/" if signed_in?
    erb :register
  end

  post "/register" do
    email = params["email"].to_s.strip.downcase
    password = params["password"].to_s
    confirmation = params["password_confirmation"].to_s
    halt 422, "Enter a valid email address." unless email.match?(/\A[^\s@]+@[^\s@]+\.[^\s@]+\z/) && email.length <= 254
    halt 422, "Password must be between 10 and 128 characters." unless (10..128).cover?(password.length)
    halt 422, "Passwords do not match." unless password == confirmation

    salt = SecureRandom.hex(16)
    begin
      DB.execute("INSERT INTO users(email, password_salt, password_hash) VALUES (?, ?, ?)",
                 [email, salt, password_digest(password, salt)])
    rescue SQLite3::ConstraintException
      halt 409, "An account with that email already exists."
    end
    session.clear
    session[:user_id] = DB.last_insert_row_id
    redirect "/"
  end

  get "/login" do
    redirect "/" if signed_in?
    erb :login
  end

  post "/login" do
    email = params["email"].to_s.strip.downcase
    user = DB.get_first_row("SELECT * FROM users WHERE email = ?", [email])
    password = params["password"].to_s
    unless user && password.length <= 128 && password_valid?(password, user["password_salt"], user["password_hash"])
      halt 401, "Email or password is incorrect."
    end
    session.clear
    session[:user_id] = user["id"]
    redirect safe_return_path(params["return_to"])
  end

  post "/logout" do
    require_login!
    session.clear
    redirect "/"
  end

  get "/new" do
    require_login!
    erb :new
  end

  post "/items" do
    require_login!
    data = LIMITS.slice("title", "description", "city").to_h { |key, max| [key, params[key].to_s.strip[0, max]] }
    if data.values.any?(&:empty?) || !CATEGORIES.include?(params["category"])
      halt 422, "Please fill in every field and choose a category."
    end
    DB.execute("INSERT INTO items(owner_id, title, description, city, category) VALUES (?, ?, ?, ?, ?)",
               [current_user["id"], data["title"], data["description"], data["city"], params["category"]])
    redirect "/items/#{DB.last_insert_row_id}"
  end

  get "/items/:id" do
    @item = item!(params["id"])
    @owner = signed_in? && @item["owner_id"] == current_user["id"]
    @existing_request = if signed_in? && !@owner
      DB.get_first_row("SELECT id, status FROM requests WHERE item_id = ? AND requester_id = ?", [@item["id"], current_user["id"]])
    end
    erb :show
  end

  post "/items/:id/requests" do
    require_login!
    item = item!(params["id"])
    halt 409, "This item is no longer available." if item["given"] == 1
    halt 403, "You cannot request your own item." if item["owner_id"] == current_user["id"]
    message = params["message"].to_s.strip[0, LIMITS["message"]]
    halt 422, "Please write a short message." if message.empty?
    begin
      DB.execute("INSERT INTO requests(item_id, requester_id, message) VALUES (?, ?, ?)",
                 [item["id"], current_user["id"], message])
    rescue SQLite3::ConstraintException
      halt 409, "You have already sent a request for this item."
    end
    redirect "/items/#{item['id']}"
  end

  get "/my-items" do
    require_login!
    @items = DB.execute("SELECT * FROM items WHERE owner_id = ? ORDER BY id DESC", [current_user["id"]])
    erb :my_items
  end

  get "/requests" do
    require_login!
    @requests = DB.execute(<<~SQL, [current_user["id"]])
      SELECT requests.id, requests.message, requests.status, requests.created_at,
             items.id AS item_id, items.title AS item_title,
             users.email AS requester_email
      FROM requests
      JOIN items ON items.id = requests.item_id
      JOIN users ON users.id = requests.requester_id
      WHERE items.owner_id = ?
      ORDER BY requests.id DESC
    SQL
    erb :requests
  end

  post "/requests/:id/status" do
    require_login!
    status = params["status"]
    halt 422, "Invalid request status." unless %w[accepted declined].include?(status)
    request = DB.get_first_row(<<~SQL, [params["id"], current_user["id"]])
      SELECT requests.id FROM requests
      JOIN items ON items.id = requests.item_id
      WHERE requests.id = ? AND items.owner_id = ?
    SQL
    halt 404, "Request not found." unless request
    DB.execute("UPDATE requests SET status = ? WHERE id = ?", [status, request["id"]])
    redirect "/requests"
  end

  post "/items/:id/given" do
    require_login!
    item = item!(params["id"])
    halt 403, "Only the owner can update this item." unless item["owner_id"] == current_user["id"]
    DB.execute("UPDATE items SET given = 1 WHERE id = ?", [item["id"]])
    redirect "/my-items"
  end
end
