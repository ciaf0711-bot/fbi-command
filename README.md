# FBI COMMAND — NATIONAL CONTROL

Version: 3.1.0

A fictional Roleplay administration platform.

## Project Files

- index.html
- server.js
- package.json
- schema.sql
- README.md

## Requirements

- Node.js 18 or newer
- Supabase project
- Railway account
- GitHub repository

## Supabase Setup

1. Open your Supabase project.
2. Open SQL Editor.
3. Back up your existing database.
4. Review schema.sql.
5. Run the SQL script.
6. Confirm that the required tables exist.

## Railway Environment Variables

Configure these variables in Railway:

SUPABASE_URL

SUPABASE_PUBLISHABLE_KEY

SUPABASE_SERVICE_ROLE_KEY

Keep the SERVICE ROLE KEY private.
Never place it inside index.html.

## Deployment

1. Upload the project files to your GitHub repository.
2. Connect the repository to Railway.
3. Set the environment variables.
4. Deploy the application.
5. Open the Railway deployment URL.
6. Test the health endpoint:

/api/health

Expected response:

{
  "status": "online",
  "system": "FBI COMMAND — NATIONAL CONTROL",
  "version": "3.1.0"
}

## Existing OWNER Account

The application does not delete or automatically modify
the existing OWNER account.

Existing account username:

edward.mark

The account must have a matching Supabase Auth user and
a matching profiles record with the same UUID.

Use the existing Supabase Auth password.

## Security

- OWNER creation is not available through the website.
- Member creation is restricted to OWNER.
- Equipment creation is restricted to OWNER.
- The service role key is server-side only.
- Row Level Security is enabled.

## Current Implementation Scope

Implemented:
- Username login
- Session validation
- Dashboard statistics
- Department navigation
- Report creation
- Case creation
- Equipment creation
- Request creation
- Announcement creation
- Member listing
- Member creation
- Notifications listing
- Activity logs

Not yet implemented:
- Record editing and deletion
- File uploads and storage
- Full department-specific workflows
- Fine-grained permissions per department
- Case assignment and review workflow
- Real-time notifications
- Password recovery interface
