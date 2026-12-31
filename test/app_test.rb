ENV["RACK_ENV"] = "test"
ENV["DB_PATH"] = ":memory:"
require "minitest/autorun"
require "rack/test"
require_relative "../app"

class AppTest < Minitest::Test
  include Rack::Test::Methods
  def app = ReUseMarket

  def setup
    ReUseMarket::DB.execute("DELETE FROM requests")
    ReUseMarket::DB.execute("DELETE FROM items")
    ReUseMarket::DB.execute("DELETE FROM users")
  end

  def register(email, password = "a-secure-password")
    post "/register", email: email, password: password, password_confirmation: password
    assert_equal 302, last_response.status
  end

  def publish(title = "Desk")
    post "/items", title: title, description: "Good condition", category: "Furniture", city: "Tunis"
    assert_equal 302, last_response.status
    last_response.location.split("/").last.to_i
  end

  def test_registration_hashes_password_and_normalizes_email
    register("Person@Example.com")
    user = ReUseMarket::DB.get_first_row("SELECT * FROM users")
    assert_equal "person@example.com", user["email"]
    refute_equal "a-secure-password", user["password_hash"]
    assert_equal 64, user["password_hash"].length
    assert_equal "/", URI(last_response.location).path
  end

  def test_rejects_weak_password_and_duplicate_email
    post "/register", email: "a@example.com", password: "short", password_confirmation: "short"
    assert_equal 422, last_response.status
    register("a@example.com")
    post "/logout"
    post "/register", email: "A@example.com", password: "a-secure-password",
                       password_confirmation: "a-secure-password"
    assert_equal 409, last_response.status
  end

  def test_login_and_logout
    register("a@example.com")
    post "/logout"
    post "/login", email: "A@example.com", password: "a-secure-password"
    assert_equal 302, last_response.status
    get "/new"
    assert_equal 200, last_response.status
    post "/logout"
    get "/new"
    assert_equal 302, last_response.status
  end

  def test_publish_search_and_private_request_flow
    register("owner@example.com")
    item_id = publish("Oak chair")
    post "/logout"
    get "/items/#{item_id}"
    assert_includes last_response.body, "Oak chair"
    refute_includes last_response.body, "owner@example.com"

    register("requester@example.com")
    post "/items/#{item_id}/requests", message: "I would love to collect this."
    assert_equal 302, last_response.status
    request_id = ReUseMarket::DB.get_first_value("SELECT id FROM requests")
    post "/requests/#{request_id}/status", status: "accepted"
    assert_equal 404, last_response.status
    post "/items/#{item_id}/requests", message: "Duplicate request"
    assert_equal 409, last_response.status
    get "/requests"
    assert_equal 200, last_response.status
    refute_includes last_response.body, "I would love to collect this."
    post "/logout"

    post "/login", email: "owner@example.com", password: "a-secure-password"
    get "/requests"
    assert_includes last_response.body, "I would love to collect this."
    assert_includes last_response.body, "requester@example.com"
    request_id = ReUseMarket::DB.get_first_value("SELECT id FROM requests")
    post "/requests/#{request_id}/status", status: "accepted"
    assert_equal 302, last_response.status
  end

  def test_only_owner_can_mark_item_given
    register("owner@example.com")
    item_id = publish
    post "/items/#{item_id}/requests", message: "I am the owner."
    assert_equal 403, last_response.status
    post "/logout"
    register("other@example.com")
    post "/items/#{item_id}/given"
    assert_equal 403, last_response.status
    post "/logout"
    post "/login", email: "owner@example.com", password: "a-secure-password"
    post "/items/#{item_id}/given"
    assert_equal 302, last_response.status
    get "/", q: "Desk"
    assert_includes last_response.body, "No items found"
  end

  def test_search_and_validation
    register("owner@example.com")
    publish("Oak chair")
    get "/", q: "chair", category: "Furniture"
    assert_includes last_response.body, "Oak chair"
    post "/items", title: "Only a title", description: "", category: "Furniture", city: "Tunis"
    assert_equal 422, last_response.status
  end
end
