pub mod rules {
    use sea_orm::entity::prelude::*;
    use serde::{Serialize, Deserialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "rules")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub port: u16,
        pub protocol: String,
        pub action: String,
        pub interface: Option<String>,
        pub src_ip: Option<String>,
        pub direction: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod settings {
    use sea_orm::entity::prelude::*;
    use serde::{Serialize, Deserialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "settings")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub key: String,
        pub value: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub use rules::Entity as Rules;
pub use rules::ActiveModel as RuleActiveModel;

pub use settings::Entity as Settings;
pub use settings::ActiveModel as SettingsActiveModel;